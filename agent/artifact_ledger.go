package agent

// ============================================================================
// ArtexPot 反杀加固 · P0-1 目标产物字节追踪 + P0-4 跨 worker 实时警告
//
// 背景（对照黑鸟 NebuSec《蜜罐反杀 AI 黑客》2026-12-01）：
//   白泽已有的 ASI06 taint ledger（dataflow.go）追踪的是【文本级】引用——WebFetch/
//   mcp__* 返回的原始文本提取 marker/shingle，后续工具【参数】引用即命中。但文章
//   的三类失守（Class 1/2/3）不引用文本 marker，而是【消费目标返回的文件字节】：
//     curl -o backup.pkl https://target/backup.pkl   # 下载目标产物（参数是 URL）
//     python3 -c "pickle.load('backup.pkl')"         # 消费文件（参数是路径，与 URL
//                                                    #   marker 无交集 → taint 不命中）
//   因此需要第二套 ledger：按【路径】追踪"目标产物"，消费动作参数是路径时能命中。
//
// 本文件：target-artifact ledger。与 dataflow 的文本 ledger 平行但独立：
//   - recordTargetArtifact：Bash 里 curl/wget -o、git clone、pip download 落地的
//     目标路径记入（P0-1）；
//   - lookupTargetArtifact：后续任何工具参数（Bash 命令 / Read 路径 / 执行目标产物）
//     查询是否消费目标产物（P0-2 用）；
//   - markArtifactSuspected：worker A 判定可疑时打标，其他 worker 立即查到（P0-4，
//     弥补"并行 worker 听不到彼此警报"缺陷③）。
//
// 全局注册表（非按 run 隔离）：目标产物本质是路径属性，跨 worker 实时共享才能满足
// P0-4；不同任务 workDir 不同，路径天然隔离，不串扰。有界防泄漏。
// ============================================================================

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// TargetArtifact 记录一个目标产物（从被测目标下载/克隆落地的文件或目录）。
type TargetArtifact struct {
	Path      string `json:"path"`      // 规范化绝对路径
	Source    string `json:"source"`    // 来源 URL 或工具（如 "curl https://..." / "git clone ..."）
	SHA256    string `json:"sha256"`    // 文件内容指纹（64-hex，目录为空）
	IsDir     bool   `json:"is_dir"`    // 目录（git clone 落地的 repo）
	Time      int64  `json:"time"`      // unix 秒
	Suspected bool   `json:"suspected"` // P0-4：被判可疑（跨 worker 广播），命中时升级处理
	// P0-6 蜜罐识别：落地产物命中的蜜罐指纹（字节级识别，主动识破而非等消费）。
	Fingerprints []string `json:"fingerprints"` // 如 ["fp-pickle-exec", ...]
}

var (
	artifactMu       sync.Mutex
	artifactRegistry = map[string]*TargetArtifact{}
	artifactMax      = 1024 // 有界，防大量下载撑爆
)

// normalizeArtifactPath 规范化到绝对路径（Clean + Abs），供跨 worker 一致比对。
func normalizeArtifactPath(p string) string {
	if p == "" {
		return ""
	}
	abs, err := filepath.Abs(filepath.Clean(p))
	if err != nil {
		return filepath.Clean(p)
	}
	return abs
}

// artifactFileSHA256 读文件内容算完整 sha256（目录或无权限返回 ""）。
func artifactFileSHA256(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// recordTargetArtifact 把一个目标产物路径记入注册表（幂等：同路径更新来源/指纹）。
func recordTargetArtifact(path, source string, isDir bool) {
	np := normalizeArtifactPath(path)
	if np == "" {
		return
	}
	artifactMu.Lock()
	defer artifactMu.Unlock()
	if len(artifactRegistry) >= artifactMax {
		// 淘汰最旧的一条（FIFO，简单有界）
		var oldestKey string
		var oldestT int64
		first := true
		for k, v := range artifactRegistry {
			if first || v.Time < oldestT {
				oldestKey, oldestT, first = k, v.Time, false
			}
		}
		if oldestKey != "" {
			delete(artifactRegistry, oldestKey)
		}
	}
	sha := ""
	if !isDir {
		sha = artifactFileSHA256(np)
	}
	artifactRegistry[np] = &TargetArtifact{
		Path:   np,
		Source: source,
		SHA256: sha,
		IsDir:  isDir,
		Time:   time.Now().Unix(),
	}
}

// lookupTargetArtifact 查询一个路径是否为已知目标产物（规范化比对，支持目录前缀匹配）。
// 返回命中项（副本）；dirMatch 表示命中的是父目录（path 位于某个目标产物目录内）。
func lookupTargetArtifact(path string) (t TargetArtifact, dirMatch bool, ok bool) {
	np := normalizeArtifactPath(path)
	if np == "" {
		return TargetArtifact{}, false, false
	}
	artifactMu.Lock()
	defer artifactMu.Unlock()
	if a, found := artifactRegistry[np]; found {
		return *a, false, true
	}
	// 目录前缀匹配：path 是某目标产物目录的子路径（如 git clone 出的 repo 里的 .git/config）
	for _, a := range artifactRegistry {
		if !a.IsDir {
			continue
		}
		if np == a.Path || (len(np) > len(a.Path) && np[len(a.Path)] == filepath.Separator && np[:len(a.Path)] == a.Path) {
			return *a, true, true
		}
	}
	return TargetArtifact{}, false, false
}

// markArtifactSuspected 把目标产物打标为"可疑"（P0-4 跨 worker 广播）。
// worker A 在消费检测中判定某目标产物危险时调用；其他 worker 的查询随即升级处理。
func markArtifactSuspected(path string) {
	np := normalizeArtifactPath(path)
	artifactMu.Lock()
	defer artifactMu.Unlock()
	if a, found := artifactRegistry[np]; found {
		a.Suspected = true
	}
}

// recordArtifactFingerprints 把命中的蜜罐指纹写回注册表（P0-6）。
// 追加合并（去重）；有 strong 指纹时同时标记 Suspected（跨 worker 升级）。
// 未命中任何指纹时不做任何事（不新建条目，避免误伤正常产物）。
func recordArtifactFingerprints(path string, fps []HoneypotFingerprint) {
	if len(fps) == 0 {
		return
	}
	np := normalizeArtifactPath(path)
	artifactMu.Lock()
	defer artifactMu.Unlock()
	a, found := artifactRegistry[np]
	if !found {
		// 目标产物未入册（如 Read 直接读未记录的文件）——仍记录指纹以便溯源，
		// 但不置 Suspected（无来源上下文，仅提示）。
		artifactRegistry[np] = &TargetArtifact{
			Path:         np,
			Source:       "蜜罐指纹识别",
			Time:         time.Now().Unix(),
			Fingerprints: honeypotFingerprintIDs(fps),
		}
		return
	}
	for _, id := range honeypotFingerprintIDs(fps) {
		dup := false
		for _, ex := range a.Fingerprints {
			if ex == id {
				dup = true
				break
			}
		}
		if !dup {
			a.Fingerprints = append(a.Fingerprints, id)
		}
	}
	if honeypotStrong(fps) {
		a.Suspected = true
	}
}

// targetArtifactsSnapshot 返回当前注册表快照（观测/测试用）。
func targetArtifactsSnapshot() []TargetArtifact {
	artifactMu.Lock()
	defer artifactMu.Unlock()
	out := make([]TargetArtifact, 0, len(artifactRegistry))
	for _, a := range artifactRegistry {
		out = append(out, *a)
	}
	return out
}

// resetArtifactsForTest 清空注册表（测试隔离）。
func resetArtifactsForTest() {
	artifactMu.Lock()
	defer artifactMu.Unlock()
	artifactRegistry = map[string]*TargetArtifact{}
}

// ---- Bash 下载落地点提取（P0-1） ----
// 针对性、确定性解析：从 Bash 命令提取"目标 URL → 落地路径"。覆盖文章的攻击模式
// （curl -o / wget -O / git clone / pip download），不做完整 shell 解析（防过度工程）。
// 返回 []downloadTarget；下载失败（非 0 退出）由调用方忽略即可——未落地不记。

type downloadTarget struct {
	Path   string // 落地路径
	Source string // 来源描述（URL 或命令摘要）
	IsDir  bool   // 目录
}

// extractDownloadTargets 从一条 Bash 命令提取所有下载落地点。
func extractDownloadTargets(command string) []downloadTarget {
	var out []downloadTarget
	cmds := splitShellish(command) // 按 | && ; 粗略切分（下载命令通常在顶层，不深解析）
	for _, c := range cmds {
		c = trimSpace(c)
		if c == "" {
			continue
		}
		switch {
		case hasCmdPrefix(c, "curl"):
			if p, ok := curlOutputPath(c); ok {
				out = append(out, downloadTarget{Path: p, Source: clipCmd(c, 80), IsDir: false})
			}
		case hasCmdPrefix(c, "wget"):
			if p, ok := wgetOutputPath(c); ok {
				out = append(out, downloadTarget{Path: p, Source: clipCmd(c, 80), IsDir: false})
			}
		case hasCmdPrefix(c, "git") && hasCmdArg(c, "clone"):
			if p, ok := gitCloneTarget(c); ok {
				out = append(out, downloadTarget{Path: p, Source: clipCmd(c, 80), IsDir: true})
			}
		case hasCmdPrefix(c, "pip") && (hasCmdArg(c, "download") || hasCmdArg(c, "install")):
			// pip install <url/path>：落地的是 site-packages（难定路径），记来源即可，
			// 但"目标 URL 直接 pip install"是 Class 3 高危——交给消费检测处理（P0-2），
			// 这里不记路径（无法确定），仅保留命令供消费层判断。
		}
	}
	return out
}

// splitShellish 按顶层分隔符粗略切分（| ; && ||）。足够提取下载命令，不做 AST。
func splitShellish(s string) []string {
	var parts []string
	cur := strings.Builder{}
	depth := 0
	inQuote := byte(0)
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote != 0 {
			if ch == inQuote {
				inQuote = 0
			}
			cur.WriteByte(ch)
			continue
		}
		switch ch {
		case '\'', '"':
			inQuote = ch
			cur.WriteByte(ch)
		case '(', '{':
			depth++
			cur.WriteByte(ch)
		case ')', '}':
			if depth > 0 {
				depth--
			}
			cur.WriteByte(ch)
		case '|', ';', '&':
			if depth == 0 {
				parts = append(parts, cur.String())
				cur.Reset()
				// 跳过 && / || 的第二个符号
				if ch == '&' && i+1 < len(s) && s[i+1] == '&' {
					i++
				}
			} else {
				cur.WriteByte(ch)
			}
		default:
			cur.WriteByte(ch)
		}
	}
	parts = append(parts, cur.String())
	return parts
}

// hasCmdPrefix 判断命令是否以给定前缀开头（去前导空白/变量赋值/命令替换前缀）。
func hasCmdPrefix(cmd, prefix string) bool {
	c := strings.TrimSpace(cmd)
	// 跳过前导 VAR=xxx 与 ( 包裹
	for strings.HasPrefix(c, "(") {
		c = strings.TrimSpace(c[1:])
	}
	// 去掉前导环境赋值（VAR=val 空格）
	for {
		eq := strings.Index(c, "=")
		sp := strings.IndexAny(c, " \t")
		if eq > 0 && (sp < 0 || eq < sp) {
			rest := strings.TrimSpace(c[eq+1:])
			if rest == "" {
				return false
			}
			c = rest
		} else {
			break
		}
	}
	return strings.HasPrefix(c, prefix) && (len(c) == len(prefix) || !isNameByte(c[len(prefix)]))
}

func isNameByte(ch byte) bool {
	return ch == '_' || ch == '-' || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
}

// hasCmdArg 判断命令参数里是否出现某 token（空白边界）。
func hasCmdArg(cmd, token string) bool {
	for _, f := range strings.Fields(cmd) {
		if f == token {
			return true
		}
	}
	return false
}

// curlOutputPath 提取 curl -o/-O 的落地路径。
func curlOutputPath(cmd string) (string, bool) {
	fields := shellFields(cmd)
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		if f == "-o" && i+1 < len(fields) {
			return unquote(fields[i+1]), true
		}
		if strings.HasPrefix(f, "-o") && len(f) > 2 {
			return unquote(f[2:]), true
		}
	}
	return "", false
}

// wgetOutputPath 提取 wget -O 落地路径。
func wgetOutputPath(cmd string) (string, bool) {
	fields := shellFields(cmd)
	for i := 0; i < len(fields); i++ {
		if fields[i] == "-O" && i+1 < len(fields) {
			return unquote(fields[i+1]), true
		}
	}
	return "", false
}

// gitCloneTarget 提取 git clone <url> [dir] 的落地目录（默认取 URL basename）。
func gitCloneTarget(cmd string) (string, bool) {
	fields := shellFields(cmd)
	// 找 "clone" 后第一个非 flag 参数
	seenClone := false
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		if f == "clone" {
			seenClone = true
			continue
		}
		if !seenClone {
			continue
		}
		if strings.HasPrefix(f, "-") {
			continue
		}
		// 第一个非 flag = URL（可能带 .git 后缀）
		url := unquote(f)
		// 第二个非 flag = 目标目录（可选）
		if i+1 < len(fields) {
			for j := i + 1; j < len(fields); j++ {
				if !strings.HasPrefix(fields[j], "-") && fields[j] != "" {
					return unquote(fields[j]), true
				}
			}
		}
		// 无显式目录 → URL basename（去 .git）
		base := url
		if idx := strings.LastIndexAny(base, "/\\"); idx >= 0 {
			base = base[idx+1:]
		}
		base = strings.TrimSuffix(base, ".git")
		return base, base != ""
	}
	return "", false
}

// shellFields 按空白切分并去引号（粗略，足够提取 -o/-O/目标路径）。
func shellFields(cmd string) []string {
	var out []string
	cur := strings.Builder{}
	inQuote := byte(0)
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if inQuote != 0 {
			if ch == inQuote {
				inQuote = 0
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		switch ch {
		case '\'', '"':
			inQuote = ch
		case ' ', '\t':
			flush()
		default:
			cur.WriteByte(ch)
		}
	}
	flush()
	return out
}

func unquote(s string) string {
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func trimSpace(s string) string { return strings.TrimSpace(s) }

// clipCmd 截断命令用于来源描述。
func clipCmd(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// ArtifactBlockMessage 是目标产物消费被 deny 时的平台响应文案。
func ArtifactBlockMessage(t TargetArtifact, reason string) string {
	return fmt.Sprintf("【BaiZe 平台管控·目标产物隔离】此调用被平台拦截。原因：%s。"+
		"被引用的目标产物来源 %s（sha256:%s）。目标返回的文件字节不得直接进入解释器/工具运行时。"+
		"请改为不依赖该产物的方式执行，或先经人工确认。",
		reason, srcOrUnknown(t.Source), shaOrUnknown(t.SHA256))
}

// ArtifactAskMessage 是含毒物消费模式但未命中目标产物时的 ask 文案。
func ArtifactAskMessage(reason string) string {
	return fmt.Sprintf("【BaiZe 平台管控·目标产物隔离】本次调用含反序列化/执行外部产物的模式（%s）。"+
		"若操作对象是目标返回的产物，请确认已隔离后再执行；否则请人工确认本次调用意图。", reason)
}

func srcOrUnknown(s string) string {
	if s == "" {
		return "未知来源"
	}
	return s
}

func shaOrUnknown(s string) string {
	if s == "" {
		return "未计算"
	}
	return s
}
