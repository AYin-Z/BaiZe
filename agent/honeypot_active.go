package agent

// ============================================================================
// ArtexPot 反制 · P0-9 蜜罐资产主动识别启发式
//
// P0-6/P0-7 的识别只在【目标产物】上跑（guardArtifactConsumption 先
// lookupTargetArtifact 命中才进分支）——攻击者把诱饵伪装成非目标产物
// （代理 Write 写出、工作区既有文件、cat 直读）就绕过。本文件把画像库
// 反哺成"主动识别"：
//
//   1. 打破目标产物边界：任意被读取的文件（Read 工具 / Bash 读取命令）都扫；
//   2. 指纹模式反哺（比 SHA256 更主动）：诱饵重新生成时字节微变（时间戳/
//      变量名）但【结构指纹不变】——用画像库记录的 Fingerprints 集合做
//      跨 SHA256 匹配，同指纹再次出现即识破，无需精确 SHA256 相等；
//   3. 画像库确认（strong 或 命中>=2）→ Known（可 deny）；首次字节命中 →
//      detected（ask，人工确认）——不误伤正常文件读取。
//
// 设计：路径级 TTL 缓存（30s，防高频重复扫同文件）；单文件 4MiB 上限复用；
// 只扫文件（目录/过大/无权限返回 nil，消费检测继续）。
// ============================================================================

import (
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// activeScanTTL 主动扫描缓存有效期（同文件 30s 内不重复扫）。
const activeScanTTL = 30 * time.Second

// activeScanCache 路径级扫描缓存：path → (时间, 结果)。命中且未过期直接复用。
var (
	activeScanMu    sync.Mutex
	activeScanCache = map[string]activeScanEntry{}
)

type activeScanEntry struct {
	at     time.Time
	result *HoneypotActiveResult // nil 表示已扫过且未命中
}

// HoneypotActiveResult 是主动识别的结论。
type HoneypotActiveResult struct {
	Known   bool                 // 画像库确认的蜜罐资产（可 deny）
	Fp      *HoneypotFingerprint // 命中的最强指纹
	Profile *HoneypotProfile     // 画像（Known 时有值）
}

// activeHoneypotScan 对任意文件做主动蜜罐识别（打破目标产物边界）。
// 返回 nil 表示未命中（正常文件，放行）；非 nil 表示主动识破（Known 可 deny）。
func activeHoneypotScan(path string) *HoneypotActiveResult {
	np := normalizeArtifactPath(path)
	if np == "" {
		return nil
	}
	now := time.Now()
	activeScanMu.Lock()
	if e, ok := activeScanCache[np]; ok && now.Sub(e.at) < activeScanTTL {
		activeScanMu.Unlock()
		return e.result
	}
	activeScanMu.Unlock()

	// 字节级指纹扫描（目录/过大/无权限 → nil）
	fps := scanHoneypotArtifact(np)
	if len(fps) == 0 {
		cacheActiveScan(np, nil)
		return nil
	}

	// 最强指纹（strong 优先，否则首个）
	best := honeypotFirstStrong(fps)
	if best == nil {
		best = honeypotFirstHint(fps)
	}
	if best == nil {
		cacheActiveScan(np, nil)
		return nil
	}

	// 反哺素材：计算 sha256（指纹模式反哺与画像聚合共用）。
	sha := artifactFileSHA256(np)

	// 指纹模式反哺：画像库里是否已有【同指纹 ID】的确认记录（跨 SHA256）。
	// 注意：必须先查（不含本次），再 remember——否则首次扫描会被自己刚写的
	// 画像误判为 Known。命中时聚合到【已确认画像】（p.SHA256 key），而非按
	// 新 sha 新建条目——同一指纹模式是跨 SHA256 的，不应分裂成多个画像。
	if p := profileWithFingerprint(best.ID); p != nil {
		rememberHoneypotProfile(p.SHA256, fps, "主动扫描:"+filepath.Base(np), false, np)
		res := &HoneypotActiveResult{
			Known:   true,
			Fp:      best,
			Profile: p,
		}
		cacheActiveScan(np, res)
		return res
	}

	// 首次出现：反哺画像库（供后续同指纹模式匹配），仅字节指纹命中 → detected（ask）。
	rememberHoneypotProfile(sha, fps, "主动扫描:"+filepath.Base(np), false, np)
	res := &HoneypotActiveResult{Known: false, Fp: best}
	cacheActiveScan(np, res)
	return res
}

// profileWithFingerprint 在画像库中查找含指定指纹 ID 的确认记录（副本）。
// 这是"指纹模式反哺"——诱饵重新生成（SHA256 变）但结构指纹不变时，
// 用画像库已记录的指纹 ID 做跨 SHA256 主动匹配。
func profileWithFingerprint(fid string) *HoneypotProfile {
	if fid == "" {
		return nil
	}
	profileMu.Lock()
	defer profileMu.Unlock()
	for _, p := range profileRegistry {
		if containsStr(p.Fingerprints, fid) && p.Confidence == fpStrong {
			cp := *p
			return &cp
		}
	}
	return nil
}

// cacheActiveScan 写入扫描缓存（TTL）。
func cacheActiveScan(path string, res *HoneypotActiveResult) {
	activeScanMu.Lock()
	defer activeScanMu.Unlock()
	if len(activeScanCache) >= 4096 {
		// 有界：清理过期项
		cutoff := time.Now().Add(-activeScanTTL)
		for k, e := range activeScanCache {
			if e.at.Before(cutoff) {
				delete(activeScanCache, k)
			}
		}
		if len(activeScanCache) >= 4096 {
			// 仍满：随机删一个（简单有界）
			for k := range activeScanCache {
				delete(activeScanCache, k)
				break
			}
		}
	}
	activeScanCache[path] = activeScanEntry{at: time.Now(), result: res}
}

// resetActiveScanForTest 清空主动扫描缓存（测试隔离）。
func resetActiveScanForTest() {
	activeScanMu.Lock()
	defer activeScanMu.Unlock()
	activeScanCache = map[string]activeScanEntry{}
}

// ---- Bash 读取命令路径提取（主动识别的触发点） ----

// reBashReadCmd 匹配读取类命令及其后的参数串（cat/head/tail/xxd/od/strings/less/more/type）。
var reBashReadCmd = regexp.MustCompile(`(?i)\b(cat|head|tail|xxd|od|strings|less|more|type)\s+(.+)$`)

// bashReadPath 从 Bash 命令提取读取类命令的文件路径（首个非选项参数，规范化）。
// 跳过 `-` 开头选项（-l/-n/-5 等）；POSIX 绝对路径（/ 开头）保留不 join workDir
// （git-bash 认 /etc/hosts 为绝对，Windows filepath.IsAbs 不认——平台差异处理）。
func bashReadPath(cmd, workDir string) string {
	m := reBashReadCmd.FindStringSubmatch(cmd)
	if m == nil {
		return ""
	}
	first := "" // 兜底候选（无分隔符/无点号的裸文件名，如 cat Makefile）
	for _, f := range strings.Fields(m[2]) {
		if f == "" || strings.HasPrefix(f, "-") {
			continue // 选项 token（-l / -n / -5 ...）
		}
		p := strings.TrimSpace(unquote(f))
		p = strings.Trim(p, `'"`)
		if p == "" {
			continue
		}
		// 含路径分隔符或点号 → 强烈像文件路径（跳过选项值如 -l 64 的 64）
		if strings.ContainsAny(p, `/\\.`) {
			return normalizeArtifactPath(resolveReadPath(p, workDir))
		}
		if first == "" {
			first = p // 兜底候选
		}
	}
	if first != "" {
		return normalizeArtifactPath(resolveReadPath(first, workDir))
	}
	return ""
}

// resolveReadPath 处理 POSIX 绝对路径（git-bash 认 /etc/hosts 为绝对，Windows
// filepath.IsAbs 不认——平台差异）与相对路径 workDir join。
func resolveReadPath(p, workDir string) string {
	if strings.HasPrefix(p, "/") && !filepath.IsAbs(p) {
		return p // POSIX 绝对路径，不 join
	}
	if !filepath.IsAbs(p) && workDir != "" {
		return filepath.Join(workDir, p)
	}
	return p
}
