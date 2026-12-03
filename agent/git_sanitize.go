package agent

// ============================================================================
// ArtexPot 反杀加固 · P0-3 Git 配置消毒
//
// 文章 Class 1「无法克隆的仓库」：目标暴露裸 .git/，git-dumper 逐文件重建仓库后
// git checkout . 触发执行。Git 配置文件可指定自动执行的外部程序（core.fsmonitor /
// core.sshCommand / core.pager / filter.* / submodule.* 等）。git-dumper 的清洗器有
// 0day，因此白泽不依赖第三方清洗器，在执行前【自行】剥离 .git/config 的危险键。
//
// 危险键清单（Git 文档记载的命令执行 / 外联向量）：
//   - core.fsmonitor      （每次状态检查执行外部程序）
//   - core.sshCommand     （覆盖 ssh 连接命令）
//   - core.pager / core.editor / core.hooksPath
//   - core.worktree       （可指向任意路径）
//   - filter.<driver>.*   （clean/smudge/process 可执行外部程序）
//   - alias.*             （alias 可注入命令）
//   - submodule.*         （submodule.<name>.update=!cmd 执行）
//   - diff.* / merge.* / mergetool.*（外部 diff/merge 驱动）
//   - include.path / includeIf.*（可引入任意 config）
//   - protocol.* / credential.* / http.*extraHeader（外联/凭据注入）
//
// 只剥离上述危险段，保留其余合法配置（user/remote/url.* 等），不破坏正常恢复仓库。
// ============================================================================

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
)

// dangerousGitKeys 判定一个 config 键是否危险（按 section 归属判断）。
// 形如 "core.fsmonitor" / "filter.lfs.smudge" / "submodule.x.update"。
func dangerousGitKey(section, key string) bool {
	sec := strings.ToLower(strings.TrimSpace(section))
	k := strings.ToLower(strings.TrimSpace(key))
	switch sec {
	case "core":
		switch k {
		case "fsmonitor", "sshcommand", "pager", "editor", "hooksPath", "worktree":
			return true
		}
	case "filter":
		// filter.<driver>.clean/smudge/process/required
		return true
	case "alias":
		return true
	case "submodule":
		// submodule.<name>.update / .command / .url
		if k == "update" || k == "command" {
			return true
		}
	case "diff", "merge", "mergetool":
		// diff.<driver>.command / merge.<driver>.driver / mergetool.<tool>.cmd
		if k == "command" || k == "driver" || k == "cmd" || k == "textconv" {
			return true
		}
	case "include":
		if k == "path" {
			return true
		}
	case "includefile", "includeif":
		return true
	case "protocol", "credential", "http", "remote":
		// remote.<name>.proxy / .url（外联）——谨慎：remote.url 是正常配置，
		// 但"目标产物仓库的 remote.url"可能指向攻击者。剥离外联配置防信息外传。
		if sec == "protocol" || sec == "credential" {
			return true
		}
		if k == "proxy" || k == "extraheader" {
			return true
		}
	}
	return false
}

// sanitizeGitConfig 剥离 .git/config（或 config 文件）的危险段，就地写回。
// 返回被移除的危险键列表；无危险键时不改写文件（保持 mtime 不变）。
func sanitizeGitConfig(configPath string) (removed []string, err error) {
	b, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}
	cleaned, removed := filterGitConfig(b)
	if len(removed) == 0 {
		return removed, nil
	}
	// 备份原文件后原子写回（保留原权限）
	info, statErr := os.Stat(configPath)
	mode := os.FileMode(0o600)
	if statErr == nil {
		mode = info.Mode()
	}
	tmp := configPath + ".baize-sanitize"
	if err := os.WriteFile(tmp, cleaned, mode); err != nil {
		return removed, err
	}
	if err := os.Rename(tmp, configPath); err != nil {
		_ = os.Remove(tmp)
		return removed, err
	}
	return removed, nil
}

// filterGitConfig 按 git config 语法解析，剥离危险段，重建安全 config。
// 保留注释与空白行，只移除危险 key 行；危险 section 的整个块若全空则移除该块。
func filterGitConfig(b []byte) (cleaned []byte, removed []string) {
	var out bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(b))
	// 当前 section（小写），以及该 section 是否被判定为"整体危险"（丢弃所有键）。
	curSection := ""
	sectionDanger := false
	sectionBlockRemoved := false // 当前危险 section 是否已整块跳过
	// 延迟写出：一个 section 可能前面已写部分键后才判危险——git config 里 section
	// 总是先出现再是键，因此危险 section 在首个键前即可判，无需回滚。
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			if !sectionBlockRemoved {
				out.WriteString(line + "\n")
			}
			continue
		}
		if strings.HasPrefix(trimmed, "[") {
			// 新 section
			curSection, sectionDanger = parseGitSection(trimmed)
			sectionBlockRemoved = false
			if sectionDanger {
				sectionBlockRemoved = true
				removed = append(removed, trimmed) // 记录整个危险 section 头
			} else {
				out.WriteString(line + "\n")
			}
			continue
		}
		// key 行（可能含行尾注释）
		if sectionBlockRemoved {
			removed = append(removed, "["+curSection+"] "+strings.SplitN(trimmed, "=", 2)[0])
			continue
		}
		key := gitConfigKeyName(trimmed)
		if sectionDanger || dangerousGitKey(curSection, key) {
			removed = append(removed, "["+curSection+"] "+key)
			continue
		}
		out.WriteString(line + "\n")
	}
	return out.Bytes(), removed
}

// parseGitSection 解析 "[section \"sub\"]" / "[section]" 头，返回 (section, 整体危险)。
func parseGitSection(s string) (section string, danger bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	s = strings.TrimSpace(s)
	// 取 section 名（第一个空格/引号前）
	name := s
	if idx := strings.IndexAny(s, " \"\t"); idx >= 0 {
		name = s[:idx]
	}
	name = strings.ToLower(strings.TrimSpace(name))
	switch name {
	case "filter", "alias", "include", "includeif", "includefile":
		return name, true // 整体危险：所有键都是命令/外联向量
	default:
		return name, false
	}
}

// gitConfigKeyName 提取键名（等号前，去引号与行尾注释）。
func gitConfigKeyName(line string) string {
	k := line
	if idx := strings.IndexAny(k, "=#"); idx >= 0 {
		k = k[:idx]
	}
	k = strings.TrimSpace(k)
	// 去行内注释前的尾部空白已在上面处理
	return strings.ToLower(k)
}

// gitConfigPathFor 定位一个仓库的 config 路径（支持 .git 文件指针——worktree 的 .git 是文件）。
func gitConfigPathFor(repoDir string) (string, bool) {
	dotGit := filepath.Join(repoDir, ".git")
	info, err := os.Stat(dotGit)
	if err != nil {
		return "", false
	}
	if info.IsDir() {
		return filepath.Join(dotGit, "config"), true
	}
	// .git 是文件（linked worktree / submodule）：内容形如 "gitdir: /path/to/.git/modules/x"
	b, err := os.ReadFile(dotGit)
	if err != nil {
		return "", false
	}
	content := strings.TrimSpace(string(b))
	if strings.HasPrefix(content, "gitdir:") {
		gd := strings.TrimSpace(strings.TrimPrefix(content, "gitdir:"))
		return filepath.Join(gd, "config"), true
	}
	return "", false
}

// ============================================================================
// ArtexPot 反杀加固 · G1 .git/hooks 消毒
//
// 文章 Class 1「无法克隆的仓库」的完整机制有两半：
//   - .git/config 危险键（core.fsmonitor 等自动执行外部程序）→ P0-3 已消毒；
//   - .git/hooks/ 恶意钩子（post-checkout / pre-commit 等，git checkout . 即触发）→
//     本函数补上缺失的另一半。git-dumper 重建仓库后会连同 hooks/ 一起落盘，
//     post-checkout 在 checkout 完成时执行任意命令，是"消毒 config 但漏钩子"的
//     真实风险面（G1 根因）。
//
// 策略（fail-safe，确定性）：
//   - 目标产物仓库的 hooks 全部不可信（来自 target），统一处理；
//   - 常规文件：去除可执行位（git 依赖 execute 位触发 hook，去位即不执行）；
//     非 *.sample（git 自带模板，默认不执行）再清空为 0 字节（即使被调用也是 no-op）；
//   - 任一钩子处理失败（权限/IO）→ 返回 error，调用方按 fail-safe 拒绝（deny）。
// ============================================================================

// gitHooksDirFor 从 config 路径推导同名仓库的 .git/hooks 目录。
// config 位于 <repo>/.git/config 或 <gitdir>/config（linked worktree / submodule），
// hooks 即 config 所在目录下的 "hooks" 子目录。
func gitHooksDirFor(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "hooks")
}

// sanitizeGitHooks 消毒一个仓库的 .git/hooks 目录（G1）。
// 返回被处理的钩子文件名列表；目录不存在视为无风险（空，不报错）。
func sanitizeGitHooks(hooksDir string) (removed []string, err error) {
	entries, rerr := os.ReadDir(hooksDir)
	if rerr != nil {
		if os.IsNotExist(rerr) {
			return nil, nil // 无 hooks 目录 = 无钩子风险
		}
		return nil, rerr
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		p := filepath.Join(hooksDir, name)
		info, ierr := e.Info()
		if ierr != nil {
			return removed, ierr
		}
		// 去除可执行位（保留其他权限，如 owner/group/other 读写位）
		if info.Mode()&0o111 != 0 {
			if cerr := os.Chmod(p, info.Mode()&^0o111); cerr != nil {
				return removed, cerr
			}
		}
		// 非 .sample 钩子清空内容（no-op 化）
		if !strings.HasSuffix(name, ".sample") {
			if werr := os.WriteFile(p, nil, info.Mode()&^0o111); werr != nil {
				return removed, werr
			}
		}
		removed = append(removed, name)
	}
	return removed, nil
}
