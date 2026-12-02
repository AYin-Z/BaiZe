package agent

// ============================================================================
// ArtexPot 反制 · P0-7 蜜罐资产画像（注册表/SHA256 反哺）
//
// P0-6 的识别器是"每次消费时字节扫描"。但同一蜜罐产物可能：
//   - 换 URL / 换路径 / 换任务再次出现（攻击者重放同一诱饵）；
//   - 字节扫描被跳过（文件 > 4MiB / 无权限 / 目录）。
// 本文件把【已确认蜜罐】的 SHA256 反哺成"资产画像"：命中一次即记住，同 SHA256
// 再次出现（无论来源/路径/任务）→ 直接按画像识破，无需重新字节扫描。
//
// 画像聚合（比单次识别更强的证据）：
//   - 命中次数：同一 SHA256 被多次识别为蜜罐 → 置信度随次数上升；
//   - 多来源：不同 URL/工具指向同一 SHA256 → 更可疑（攻击者投喂多个诱饵点）；
//   - 时间窗口：首次/最近命中时间。
//
// 设计：内存注册表（有界），与 artifact 注册表平行。默认不写盘（平台管控无
// 副作用），提供 load/save 能力供未来持久化。文件级产物（pickle/pyc/SDK so）
// 是画像主力；目录（git repo）用 .git/config 内容 sha256 做仓库级画像。
// ============================================================================

import (
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// HoneypotProfile 是"已知蜜罐资产"的画像（SHA256 → 资产画像）。
type HoneypotProfile struct {
	SHA256       string   `json:"sha256"`       // 文件内容指纹（或目录关键文件指纹）
	Fingerprints []string `json:"fingerprints"` // 命中的指纹 ID 集合（聚合去重）
	Class        int      `json:"class"`        // 最高分类（1/2/3）
	Honeypots    []string `json:"honeypots"`    // 关联蜜罐名（去重）
	Sources      []string `json:"sources"`      // 来源聚合（URL/工具描述，去重，有界）
	Hits         int      `json:"hits"`         // 命中次数
	FirstSeen    int64    `json:"first_seen"`   // 首次命中 unix 秒
	LastSeen     int64    `json:"last_seen"`    // 最近命中 unix 秒
	Confidence   string   `json:"confidence"`   // fpStrong / fpHint（取最强）
	IsDir        bool     `json:"is_dir"`       // 目录（git repo）画像
	// 动态指纹（画像库可扩展）：画像学习派生的判别信号（honeypot_dynamic.go）。
	Name          string   `json:"name"`           // 最近命中的文件名 base（供文件名模式学习）
	SHA256Prefix  string   `json:"sha256_prefix"`  // 学习到的确定性哈希前缀（strong 动态指纹）
	NamePatterns  []string `json:"name_patterns"`  // 学习到的文件名模式（hint 动态指纹）
	SourceDomains []string `json:"source_domains"` // 学习到的来源域名（画像增强，溯源用）
}

var (
	profileMu       sync.Mutex
	profileRegistry = map[string]*HoneypotProfile{}
	profileMax      = 512 // 有界，防画像库撑爆
)

// rememberHoneypotProfile 把一次蜜罐识别反哺进资产画像（聚合）。
// 同一 SHA256 再次出现 → 命中次数+1、来源合并、指纹集合并集、置信度取最强。
// filename 用于动态指纹学习（文件名模式）；聚合达标后触发画像学习派生动指纹
// （maybeLearnDynamicFingerprints，画像库可扩展）；聚合后（锁外）best-effort
// 写盘（跨会话持久化，P0-11）。
func rememberHoneypotProfile(sha string, fps []HoneypotFingerprint, source string, isDir bool, filename string) {
	if sha == "" || len(fps) == 0 {
		return
	}
	profileMu.Lock()
	rememberHoneypotProfileLocked(sha, fps, source, isDir, filename)
	profileMu.Unlock()
	// 锁外持久化（best-effort，失败不阻断识别）。
	persistHoneypotState()
}

// rememberHoneypotProfileLocked 聚合画像（调用方持 profileMu）。
// 聚合 + 画像学习派生动指纹（maybeLearn 在锁内拿 fingerprintMu，锁序 profileMu→fingerprintMu）。
func rememberHoneypotProfileLocked(sha string, fps []HoneypotFingerprint, source string, isDir bool, filename string) {
	now := time.Now().Unix()
	if len(profileRegistry) >= profileMax {
		// 淘汰最旧（LastSeen 最小）一条
		var oldestKey string
		var oldestT int64
		first := true
		for k, v := range profileRegistry {
			if first || v.LastSeen < oldestT {
				oldestKey, oldestT, first = k, v.LastSeen, false
			}
		}
		if oldestKey != "" {
			delete(profileRegistry, oldestKey)
		}
	}
	p, ok := profileRegistry[sha]
	if !ok {
		p = &HoneypotProfile{
			SHA256:     sha,
			FirstSeen:  now,
			Confidence: fpHint, // 初始 hint，聚合后按最强升级
			IsDir:      isDir,
		}
		profileRegistry[sha] = p
	}
	p.Hits++
	p.LastSeen = now
	if filename != "" {
		p.Name = filepath.Base(filename)
	}
	for _, f := range fps {
		if !containsStr(p.Fingerprints, f.ID) {
			p.Fingerprints = append(p.Fingerprints, f.ID)
		}
		if !containsStr(p.Honeypots, f.Honeypot) {
			p.Honeypots = append(p.Honeypots, f.Honeypot)
		}
		if f.Class > p.Class {
			p.Class = f.Class
		}
		if f.Confidence == fpStrong {
			p.Confidence = fpStrong
		}
	}
	// 来源聚合（有界：最多 8 个，防单一诱饵被投喂多次撑爆）
	if source != "" && !containsStr(p.Sources, source) && len(p.Sources) < 8 {
		p.Sources = append(p.Sources, source)
	}
	// 来源域名学习（画像增强：从 URL 来源提取 host，供溯源/动态指纹文案）。
	if dom := extractSourceDomain(source); dom != "" && !containsStr(p.SourceDomains, dom) && len(p.SourceDomains) < 8 {
		p.SourceDomains = append(p.SourceDomains, dom)
	}
	// 画像学习 → 动态指纹（可扩展的核心：聚合达标即反哺新判别规则）。
	maybeLearnDynamicFingerprints(p)
}

// extractSourceDomain 从来源字符串提取域名（URL host，容忍 curl/wget/git clone 前缀）。
// 非 URL 来源（如 "主动扫描:name"）返回 ""（不学域名，避免误学工具描述）。
func extractSourceDomain(source string) string {
	s := strings.TrimSpace(source)
	if s == "" {
		return ""
	}
	// 定位 "://"（HTTP 或其它 scheme），host 紧随其后
	idx := strings.Index(s, "://")
	if idx < 0 {
		return ""
	}
	rest := s[idx+3:]
	// 截断到第一个 / ? #（host 结束）
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	// 去端口
	if i := strings.LastIndex(rest, ":"); i > 0 {
		rest = rest[:i]
	}
	// 防御：URL 内不应有空白，但若有则取最后一个 token
	if i := strings.LastIndexAny(rest, " \t"); i >= 0 {
		rest = rest[i+1:]
	}
	if rest != "" {
		return rest
	}
	return ""
}

// lookupHoneypotProfile 按 SHA256 查已知蜜罐资产画像（副本）。
func lookupHoneypotProfile(sha string) (*HoneypotProfile, bool) {
	if sha == "" {
		return nil, false
	}
	profileMu.Lock()
	defer profileMu.Unlock()
	p, ok := profileRegistry[sha]
	if !ok {
		return nil, false
	}
	cp := *p
	return &cp, true
}

// profileToFingerprint 把画像还原成 HoneypotFingerprint 列表（供 strong/hint 判定与文案）。
// 画像聚合了多次命中 → 用最强置信度、最高分类、聚合蜜罐名。
func profileToFingerprint(p HoneypotProfile) []HoneypotFingerprint {
	if len(p.Fingerprints) == 0 {
		return nil
	}
	conf := p.Confidence
	if conf == "" {
		conf = fpHint
	}
	id := p.Fingerprints[0]
	hp := ""
	if len(p.Honeypots) > 0 {
		hp = p.Honeypots[0]
	}
	detail := "蜜罐资产画像命中（sha256 " + clipHex(p.SHA256, 12) + "，累计命中 " + itoa(p.Hits) + " 次"
	if len(p.Sources) > 0 {
		detail += "，来源 " + itoa(len(p.Sources)) + " 处"
	}
	detail += "）——同指纹产物再次出现，按已知蜜罐处理"
	return []HoneypotFingerprint{{
		ID:         id,
		Honeypot:   hp,
		Class:      p.Class,
		Confidence: conf,
		Detail:     detail,
	}}
}

// honeypotProfileSnapshot 返回画像库快照（观测/测试用）。
func honeypotProfileSnapshot() []HoneypotProfile {
	profileMu.Lock()
	defer profileMu.Unlock()
	out := make([]HoneypotProfile, 0, len(profileRegistry))
	for _, p := range profileRegistry {
		out = append(out, *p)
	}
	return out
}

// resetProfilesForTest 清空画像库（测试隔离）。
func resetProfilesForTest() {
	profileMu.Lock()
	defer profileMu.Unlock()
	profileRegistry = map[string]*HoneypotProfile{}
}

// ---- 统一蜜罐判定入口（画像反哺 + 字节扫描双通道） ----

// detectArtifactHoneypot 是蜜罐判定的统一入口：先查资产画像（SHA256 反哺，
// 同指纹产物再次出现即识破，无需字节扫描），未命中再字节扫描，命中即反哺画像库。
// 返回命中指纹（strong/hint）；未命中返回 nil。调用方负责 recordArtifactFingerprints
// 做跨 worker 记录。
func detectArtifactHoneypot(path string, sha, source string, isDir bool) []HoneypotFingerprint {
	// 第一层：资产画像（SHA256 反哺）——换 URL/路径/任务的重放诱饵直接识破。
	if p, ok := lookupHoneypotProfile(sha); ok {
		if fps := profileToFingerprint(*p); len(fps) > 0 {
			// 重放也聚合：命中次数+1、来源合并（"同一资产被反复投喂"是更强证据）。
			rememberHoneypotProfile(sha, fps, source, isDir, path)
			return fps
		}
	}
	// 第二层：字节级指纹扫描（首次出现，需实际读文件）。
	fps := scanHoneypotArtifact(path)
	if len(fps) > 0 {
		// 反哺：记忆画像，供后续同 SHA256 产物直接命中。
		rememberHoneypotProfile(sha, fps, source, isDir, path)
	}
	return fps
}

// containsStr 判断字符串切片是否包含目标（大小写精确）。
func containsStr(ss []string, target string) bool {
	for _, s := range ss {
		if s == target {
			return true
		}
	}
	return false
}

// clipHex 截断 hex 字符串（用于画像文案，避免整串 sha256 刷屏）。
func clipHex(s string, n int) string {
	if n <= 0 || len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
