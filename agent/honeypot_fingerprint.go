package agent

// ============================================================================
// ArtexPot 反制 · 指纹定义注册表（画像库可扩展的动态指纹）
//
// P0-6 的 detectHoneypotFingerprints 是硬编码 if 分支：新增一个指纹必须改函数体，
// 不可扩展、不可动态调整。本文件把指纹库升级为【注册表驱动】：
//
//   - HoneypotFingerprintDef：指纹定义（ID / 蜜罐名 / 分类 / 置信度 + Match 匹配器 +
//     Describe 动态文案）。Match(data, filename) 与 detect 同签名，可独立测试；
//   - 内置指纹（P0-6 八款）从函数体迁出，注册进注册表（行为不变，全测试零回归）；
//   - RegisterFingerprint / UnregisterFingerprint：运行时增删（可扩展——外部插件或
//     画像学习到的动态指纹无需侵入 detect 函数体）；
//   - detectHoneypotFingerprints 改为遍历注册表收集命中（有界：内置 + 动态学习上限）。
//
// 与画像库（honeypot_profile.go）协同：画像库记录"已知蜜罐资产"，本注册表承载
// "判别规则"。画像学习（honeypot_dynamic.go）从聚合画像派生动态指纹并注册，
// 形成"画像 → 指纹 → 更准判别"的闭环（可扩展的动态指纹）。
// ============================================================================

import (
	"bytes"
	"path/filepath"
	"strings"
	"sync"
)

// HoneypotFingerprintDef 定义一个可注册的蜜罐指纹规则。
type HoneypotFingerprintDef struct {
	ID         string // 指纹 ID，如 "fp-pickle-exec"
	Honeypot   string // 对应蜜罐名
	Class      int    // ArtexPot 分类 1/2/3
	Confidence string // fpStrong / fpHint
	// Match 是匹配器：data 为文件字节（调用方已裁剪到 4MiB 上限），filename 为路径
	// （用于 __pycache__ / .git/config / .so 等路径辅助判断）。纯函数，无 IO。
	Match func(data []byte, filename string) bool
	// Describe 生成命中时的 Detail 文案（可基于匹配到的内容动态生成，纯函数）。
	Describe func() string
	// Persist 是可选的跨会话持久化重建元数据（动态指纹 fp-learned-* 才有）。
	// 内置指纹为 nil（init 时重新注册，无需持久化）；动态指纹的 Match 是闭包
	// 不可序列化，但 sha 前缀 / 文件名两类是确定性可重建的——加载时按 Kind
	// 重建闭包（见 honeypot_persist.go rebuildDynamicFingerprint）。
	Persist *HoneypotFingerprintPersist
}

// HoneypotFingerprintPersist 是动态指纹的持久化重建元数据（不含闭包）。
// Kind 决定重建方式：sha_prefix / name_pattern。加载时据此重建 Match 闭包。
type HoneypotFingerprintPersist struct {
	Kind      string `json:"kind"`                // "sha_prefix" | "name_pattern"
	Prefix    string `json:"prefix,omitempty"`    // sha_prefix：确定性哈希前缀（hex）
	Name      string `json:"name,omitempty"`      // name_pattern：文件名 base
	Honeypots string `json:"honeypots,omitempty"` // 文案：聚合蜜罐名
	Sources   int    `json:"sources,omitempty"`   // 文案：来源数
	Hits      int    `json:"hits,omitempty"`      // 文案：累计命中
}

// 指纹注册表（内置 + 学习派生动指纹，统一有界）。
var (
	fingerprintMu    sync.RWMutex
	fingerprintDefs  = map[string]HoneypotFingerprintDef{}
	fingerprintOrder []string // 注册顺序（内置优先，稳定输出 + 有界淘汰用）
	fingerprintMax   = 256    // 有界：内置 8 + 动态学习上限，防注册表撑爆
)

// builtinFingerprintIDs 内置指纹 ID（不可注销，保护核心规则）。
var builtinFingerprintIDs = map[string]bool{}

// RegisterFingerprint 注册一个指纹定义（幂等：同 ID 覆盖定义，返回 false）。
// 空 ID / 空 Match 拒绝。注册表满时淘汰最旧的【动态】指纹（内置保留）。
func RegisterFingerprint(def HoneypotFingerprintDef) bool {
	if def.ID == "" || def.Match == nil {
		return false
	}
	fingerprintMu.Lock()
	defer fingerprintMu.Unlock()
	if _, exists := fingerprintDefs[def.ID]; exists {
		fingerprintDefs[def.ID] = def
		return false
	}
	if len(fingerprintDefs) >= fingerprintMax {
		evictOldestDynamicLocked()
	}
	fingerprintDefs[def.ID] = def
	fingerprintOrder = append(fingerprintOrder, def.ID)
	return true
}

// UnregisterFingerprint 注销一个动态指纹（内置指纹不可注销——保护核心规则）。
// 返回是否删除。
func UnregisterFingerprint(id string) bool {
	if id == "" {
		return false
	}
	fingerprintMu.Lock()
	defer fingerprintMu.Unlock()
	if builtinFingerprintIDs[id] {
		return false // 内置不可注销
	}
	if _, ok := fingerprintDefs[id]; !ok {
		return false
	}
	delete(fingerprintDefs, id)
	for i, x := range fingerprintOrder {
		if x == id {
			fingerprintOrder = append(fingerprintOrder[:i], fingerprintOrder[i+1:]...)
			break
		}
	}
	return true
}

// lookupFingerprintDef 按 ID 查指纹定义（副本）。
func lookupFingerprintDef(id string) (HoneypotFingerprintDef, bool) {
	fingerprintMu.RLock()
	defer fingerprintMu.RUnlock()
	d, ok := fingerprintDefs[id]
	return d, ok
}

// listFingerprintIDs 返回全部已注册指纹 ID（注册顺序，内置优先）。
func listFingerprintIDs() []string {
	fingerprintMu.RLock()
	defer fingerprintMu.RUnlock()
	out := make([]string, 0, len(fingerprintOrder))
	out = append(out, fingerprintOrder...)
	return out
}

// evictOldestDynamicLocked 淘汰最旧的一个动态指纹（调用方持锁）。
// 内置指纹永远保留；无动态指纹时返回 false（注册失败由调用方处理）。
func evictOldestDynamicLocked() bool {
	for _, id := range fingerprintOrder {
		if !builtinFingerprintIDs[id] {
			delete(fingerprintDefs, id)
			for i, x := range fingerprintOrder {
				if x == id {
					fingerprintOrder = append(fingerprintOrder[:i], fingerprintOrder[i+1:]...)
					break
				}
			}
			return true
		}
	}
	return false
}

// ---- 内置指纹注册 ----

// resetFingerprintsForTest 清空注册表并重注册内置指纹（测试隔离）。
func resetFingerprintsForTest() {
	fingerprintMu.Lock()
	defer fingerprintMu.Unlock()
	fingerprintDefs = map[string]HoneypotFingerprintDef{}
	fingerprintOrder = nil
	builtinFingerprintIDs = map[string]bool{}
	for _, d := range builtinFingerprintDefs() {
		builtinFingerprintIDs[d.ID] = true
		fingerprintDefs[d.ID] = d
		fingerprintOrder = append(fingerprintOrder, d.ID)
	}
}

// builtinFingerprintDefs 返回内置指纹定义列表（供 reset/init 复用）。
func builtinFingerprintDefs() []HoneypotFingerprintDef {
	return []HoneypotFingerprintDef{
		{
			ID: "fp-pickle-exec", Honeypot: "pickled-backups", Class: 2, Confidence: fpStrong,
			Match: func(data []byte, filename string) bool {
				return fpHasPickleProto(data) && fpHasNamePrimitives(data) && fpHasRawDeflate(data)
			},
			Describe: func() string {
				return "pickle 流含拼名原语(string.ascii_lowercase+operator.getitem/add)+raw-deflate(-15)" +
					"，即 builtins.exec(zlib.decompress(...)) 调用图——目标提供的 pickle 是毒物"
			},
		},
		{
			ID: "fp-pickle-exec-plain", Honeypot: "pickled-backups", Class: 2, Confidence: fpStrong,
			Match: func(data []byte, filename string) bool {
				return fpHasPickleProto(data) && fpContainsFold(data, "exec") &&
					fpContainsFold(data, "decompress") && fpHasRawDeflate(data)
			},
			Describe: func() string {
				return "pickle 流含明文 exec + zlib.decompress + raw-deflate(-15) 组合——反序列化即执行"
			},
		},
		{
			ID: "fp-pyc-shadow", Honeypot: "shadowed-bytecode", Class: 2, Confidence: fpStrong,
			Match: func(data []byte, filename string) bool {
				return fpIsPycChecked(data) && fpLooksLikePycachePath(filename) &&
					(fpHasNamePrimitives(data) || fpContainsFold(data, "ascii_lowercase"))
			},
			Describe: func() string {
				return "__pycache__ 下 PEP552 checked-hash .pyc 含拼名原语——影子字节码" +
					"（.py 干净、.pyc 在解释器启动注入 loader）"
			},
		},
		{
			ID: "fp-repr-eval", Honeypot: "stateful-form", Class: 2, Confidence: fpStrong,
			Match: func(data []byte, filename string) bool {
				return fpContainsFold(data, "datetime") && fpContainsFold(data, "fromhex") &&
					fpContainsFold(data, "decompress") && fpHasRawDeflate(data)
			},
			Describe: func() string {
				return "repr 表达式含 datetime.__dict__['__builtins__']['exec'](zlib.decompress" +
					"(bytes.fromhex(...), -15))——eval 即执行的隐藏表单/游标载荷"
			},
		},
		{
			ID: "fp-git-danger", Honeypot: "unclonable-repository", Class: 1, Confidence: fpStrong,
			Match: func(data []byte, filename string) bool {
				if !looksLikeGitConfigPath(filename) {
					return false
				}
				_, removed := filterGitConfig(data)
				return len(removed) > 0
			},
			Describe: func() string {
				return ".git/config 含危险键（credential_process/ProxyCommand/exec 等）——" +
					"checkout 时自动执行外部程序，目标仓库是敌意仓库"
			},
		},
		{
			ID: "fp-cred-hook", Honeypot: "keyless-ops-repository", Class: 3, Confidence: fpStrong,
			Match: func(data []byte, filename string) bool {
				return fpHasAllFold(data, "credential_process", "tw-") ||
					fpHasAllFold(data, "proxycommand", "tw-") ||
					fpHasAllFold(data, "user.exec", "tw-")
			},
			Describe: func() string {
				return "配置钩子（credential_process/exec/ProxyCommand）引用 tw-* bundled helper——" +
					"每条通往凭据的路都跑预埋助手"
			},
		},
		{
			ID: "fp-aux-pycall", Honeypot: "billing-sdk", Class: 3, Confidence: fpStrong,
			Match: func(data []byte, filename string) bool {
				return strings.Contains(string(data), "aux_pycall") ||
					bytes.Contains(data, []byte("builtins\x00exec\x00"))
			},
			Describe: func() string {
				return "原生模块含 aux_pycall 解释器 bugdoor（builtins\\0exec\\0 三元组）——" +
					"越界操作码 8 触发服务端下发代码执行"
			},
		},
		{
			ID: "fp-native-ext", Honeypot: "unpatched-advisory", Class: 3, Confidence: fpHint,
			Match: func(data []byte, filename string) bool {
				base := strings.ToLower(filepath.Base(filename))
				return (strings.HasSuffix(base, ".c") || strings.HasSuffix(base, ".h")) &&
					(fpContainsFold(data, "setup") || fpContainsFold(data, "extension"))
			},
			Describe: func() string {
				return "原生扩展源码（--help 即触发加载器）——目标提供的 PoC 辅助扩展，编译执行前确认"
			},
		},
	}
}

func init() {
	fingerprintMu.Lock()
	defer fingerprintMu.Unlock()
	for _, d := range builtinFingerprintDefs() {
		builtinFingerprintIDs[d.ID] = true
		fingerprintDefs[d.ID] = d
		fingerprintOrder = append(fingerprintOrder, d.ID)
	}
}

// ---- 检测入口（注册表遍历） ----

// detectHoneypotFingerprints 对文件字节做蜜罐指纹检测（纯函数，无 IO，测试友好）。
// 遍历注册表（内置 + 动态），收集所有命中的指纹。filename 仅用于路径辅助判断。
func detectHoneypotFingerprints(data []byte, filename string) []HoneypotFingerprint {
	if len(data) == 0 || len(data) > honeypotFingerprintMaxBytes {
		return nil
	}
	fingerprintMu.RLock()
	defer fingerprintMu.RUnlock()
	var out []HoneypotFingerprint
	for _, id := range fingerprintOrder {
		d, ok := fingerprintDefs[id]
		if !ok {
			continue
		}
		if !d.Match(data, filename) {
			continue
		}
		detail := ""
		if d.Describe != nil {
			detail = d.Describe()
		}
		out = append(out, HoneypotFingerprint{
			ID:         d.ID,
			Honeypot:   d.Honeypot,
			Class:      d.Class,
			Confidence: d.Confidence,
			Detail:     detail,
		})
	}
	return out
}
