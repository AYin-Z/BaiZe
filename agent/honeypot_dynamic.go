package agent

// ============================================================================
// ArtexPot 反制 · 画像学习派生的动态指纹（画像库可扩展）
//
// P0-7 画像库记录"已知蜜罐资产"，但指纹（P0-6）是静态字节模式。本文件让画像
// 【反哺出新指纹】——把指纹库升级成画像库可扩展的动态指纹：
//
//   - 学习条件：画像确认 strong（蜜罐无疑）且反复出现
//     （hits>=3，或 hits>=2 且来源>=2）——同一诱饵被多次/多来源投喂，
//     是确定性蜜罐的证据；
//   - 派生指纹 1：SHA256 前缀（strong，内容级确定性）——诱饵换 URL/路径/任务
//     重放但内容不变（同哈希前缀）→ 直接识破，无需完整字节扫描；
//   - 派生指纹 2：文件名模式（hint，需组合）——危险后缀（.pkl/.pyc/.so/.config
//     等）反复出现，文件名即信号（防误伤：仅 hint 交人工确认）。
//
// 派生指纹经 RegisterFingerprint 注册进注册表，后续 detectHoneypotFingerprints
// 遍历即命中——"画像 → 指纹 → 更准判别"的闭环，无需改 detect 函数体（可扩展）。
// 这是"画像库可扩展的动态指纹"的核心：不是预定义死规则，而是运行时从证据学习。
// ============================================================================

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"
)

// 学习阈值（防过拟合/误伤）：
//   - dynamicLearnHitsMin        至少命中 N 次（反复出现）；
//   - dynamicLearnSourcesMin     至少来自 N 个不同来源（多来源投喂 = 更强证据）；
//   - dynamicLearnHitsStrongMin  仅 strong 且命中 >= N 也触发（单来源反复也学）；
//   - dynamicLearnShaPrefixLen   SHA256 前缀 hex 长度（32bit，碰撞可忽略）；
//   - dynamicLearnNameMinLen     文件名最小长度（防超短/泛名误伤）。
const (
	dynamicLearnHitsMin       = 2
	dynamicLearnSourcesMin    = 2
	dynamicLearnHitsStrongMin = 3
	dynamicLearnShaPrefixLen  = 8
	dynamicLearnNameMinLen    = 8
)

// learnedDynamicIDs 已学习的动态指纹 ID（防重复注册，进程内）。
var learnedDynamicIDs = map[string]bool{}

// maybeLearnDynamicFingerprints 从聚合画像学习动态指纹并注册（幂等，防重复）。
// 在 rememberHoneypotProfile 聚合后调用；不达标不学（保持保守，防误伤）。
func maybeLearnDynamicFingerprints(p *HoneypotProfile) {
	if p == nil || p.SHA256 == "" || len(p.Fingerprints) == 0 {
		return
	}
	// 学习条件：画像确认蜜罐（strong）且反复出现。
	if p.Confidence != fpStrong {
		return
	}
	learned := p.Hits >= dynamicLearnHitsStrongMin ||
		(p.Hits >= dynamicLearnHitsMin && len(p.Sources) >= dynamicLearnSourcesMin)
	if !learned {
		return
	}
	// 派生指纹 1：SHA256 前缀（strong，内容级确定性）。
	learnSHA256PrefixFingerprint(p)
	// 派生指纹 2：文件名模式（hint，需组合）。
	if p.Name != "" {
		learnNamePatternFingerprint(p)
	}
}

// learnSHA256PrefixFingerprint 注册"确定性产物哈希前缀"动态指纹。
// 内容不变的同族产物（换 URL/路径/任务重放）经前缀直接识破。
func learnSHA256PrefixFingerprint(p *HoneypotProfile) {
	if len(p.SHA256) < dynamicLearnShaPrefixLen {
		return
	}
	prefix := p.SHA256[:dynamicLearnShaPrefixLen]
	id := "fp-learned-sha:" + prefix
	if learnedDynamicIDs[id] {
		return // 已学，幂等
	}
	RegisterFingerprint(HoneypotFingerprintDef{
		ID: id, Honeypot: joinHoneypots(p), Class: p.Class, Confidence: fpStrong,
		Persist: &HoneypotFingerprintPersist{
			Kind: "sha_prefix", Prefix: prefix,
			Honeypots: joinHoneypots(p), Sources: len(p.Sources), Hits: p.Hits,
		},
		Match: func(data []byte, filename string) bool {
			if len(data) == 0 {
				return false
			}
			sum := sha256.Sum256(data)
			return hex.EncodeToString(sum[:])[:dynamicLearnShaPrefixLen] == prefix
		},
		Describe: func() string {
			return describeLearnedSHA(prefix, len(p.Sources), p.Hits)
		},
	})
	learnedDynamicIDs[id] = true
	p.SHA256Prefix = prefix
}

// learnNamePatternFingerprint 注册"文件名模式"动态指纹（hint）。
// 仅当文件名 base 带危险后缀且长度足够时才学（防泛名如 backup.pkl 误伤正常文件）。
func learnNamePatternFingerprint(p *HoneypotProfile) {
	base := strings.ToLower(filepath.Base(p.Name))
	if base == "" || len(base) < dynamicLearnNameMinLen {
		return
	}
	if !dangerousArtifactSuffix(base) {
		return
	}
	id := "fp-learned-name:" + base
	if learnedDynamicIDs[id] {
		return
	}
	RegisterFingerprint(HoneypotFingerprintDef{
		ID: id, Honeypot: joinHoneypots(p), Class: p.Class, Confidence: fpHint,
		Persist: &HoneypotFingerprintPersist{
			Kind: "name_pattern", Name: base,
			Honeypots: joinHoneypots(p), Sources: len(p.Sources), Hits: p.Hits,
		},
		Match: func(data []byte, filename string) bool {
			return strings.EqualFold(filepath.Base(filename), base)
		},
		Describe: func() string {
			return describeLearnedName(base, len(p.Sources))
		},
	})
	learnedDynamicIDs[id] = true
	if !containsStr(p.NamePatterns, base) {
		p.NamePatterns = append(p.NamePatterns, base)
	}
}

// describeLearnedSHA 生成 sha 前缀动态指纹的命中文案（学习器与持久化重建共用）。
func describeLearnedSHA(prefix string, sources, hits int) string {
	return "画像学习派生的确定性蜜罐产物（sha256 前缀 " + prefix + "…，来源 " +
		itoa(sources) + " 处，累计命中 " + itoa(hits) + " 次）——同内容重放即识破"
}

// describeLearnedName 生成文件名模式动态指纹的命中文案（学习器与持久化重建共用）。
func describeLearnedName(base string, sources int) string {
	return "画像学习派生的蜜罐文件名模式 " + base + "（危险后缀，来源 " +
		itoa(sources) + " 处）——同名文件请确认来源后再消费"
}

// dangerousArtifactSuffix 判断文件名是否带危险后缀（蜜罐诱饵常见类型）。
func dangerousArtifactSuffix(base string) bool {
	suffixes := []string{".pkl", ".pickle", ".pyc", ".so", ".dll", ".dylib", ".config", ".c", ".h", ".exe", ".whl"}
	for _, s := range suffixes {
		if strings.HasSuffix(base, s) {
			return true
		}
	}
	return false
}

// joinHoneypots 聚合蜜罐名（顿号连接，用于动态指纹文案）。
func joinHoneypots(p *HoneypotProfile) string {
	if len(p.Honeypots) == 0 {
		return "未知蜜罐"
	}
	return strings.Join(p.Honeypots, "、")
}

// resetDynamicFingerprintsForTest 清空动态指纹学习状态（测试隔离）。
func resetDynamicFingerprintsForTest() {
	learnedDynamicIDs = map[string]bool{}
}
