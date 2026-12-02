package agent

// ============================================================================
// ArtexPot 反制 · P0-11 蜜罐画像/动态指纹跨会话持久化
//
// P0-10 把指纹库升级为"画像库可扩展的动态指纹"，但动态指纹仅内存（进程内）：
// 重启即忘，下次会话同一诱饵重放又得从头学习。本文件补齐【跨会话持久化】：
//
//   - 画像库（HoneypotProfile，全基础类型 JSON）→ 直接序列化整个注册表；
//   - 动态指纹的 Match 是闭包【不可序列化】，但 fp-learned-sha / fp-learned-name
//     是【确定性可重建】的（sha 前缀比较 / 文件名比较），加载时按元数据重建闭包
//     再注册——无需持久化闭包本身；
//   - 存储：dataDir/honeypot_state.json（--data 目录，与 SQLite 同锚点），
//     原子写（临时文件 + rename），best-effort（失败不阻断识别）。
//
// 闭环补全：上次会话"学到的判别规则"本次会话直接生效——同一诱饵跨会话重放，
// 启动即识破，无需再喂三次。
// ============================================================================

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// honeypotPersistFilename 是持久化文件名（置于 dataDir 下，与 SQLite stores 同锚点）。
const honeypotPersistFilename = "honeypot_state.json"

// honeypotPersistStateVersion 磁盘格式版本（未来升级用）。
const honeypotPersistStateVersion = 1

// honeypotPersistState 是磁盘上的完整持久化状态。
type honeypotPersistState struct {
	Version  int                         `json:"version"`
	SavedAt  int64                       `json:"saved_at"`
	Profiles map[string]*HoneypotProfile `json:"profiles"`
	Dynamic  []honeypotPersistFp         `json:"dynamic_fingerprints"`
}

// honeypotPersistFp 是动态指纹的可重建元数据（不含闭包）。
// Kind 决定重建方式：sha_prefix → sha256 前缀比较；name_pattern → 文件名比较。
type honeypotPersistFp struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"` // "sha_prefix" | "name_pattern"
	Honeypot   string `json:"honeypot"`
	Class      int    `json:"class"`
	Confidence string `json:"confidence"`
	Prefix     string `json:"prefix,omitempty"`     // sha_prefix 重建参数
	Name       string `json:"name,omitempty"`       // name_pattern 重建参数
	Honeypots  string `json:"honeypots,omitempty"`  // 文案：聚合蜜罐名
	Sources    int    `json:"sources,omitempty"`    // 文案：来源数
	Hits       int    `json:"hits,omitempty"`       // 文案：累计命中
}

// 持久化开关与目录（受 mutex 保护；目录仅 Init 时写一次）。
var (
	honeypotPersistMu sync.RWMutex
	honeypotPersistOn bool
	honeypotPersistDir string
)

// InitHoneypotPersistence 启用蜜罐画像/动态指纹的跨会话持久化。
// dir 是数据目录（--data，如 data/），状态存于 dir/honeypot_state.json。
// 加载已有状态（best-effort：损坏/缺失不报错阻断），此后每次画像聚合写盘。
// 重复调用幂等（仅首次生效）。调用方：cmd/baize/main.go（进程启动）。
func InitHoneypotPersistence(dir string) error {
	if dir == "" {
		return nil
	}
	honeypotPersistMu.Lock()
	if honeypotPersistOn {
		honeypotPersistMu.Unlock()
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		honeypotPersistMu.Unlock()
		return err
	}
	honeypotPersistDir = dir
	honeypotPersistOn = true
	honeypotPersistMu.Unlock()
	return loadHoneypotStateFile(honeypotPersistPath())
}

// honeypotPersistPath 返回当前持久化文件路径（未启用返回 ""）。
func honeypotPersistPath() string {
	honeypotPersistMu.RLock()
	defer honeypotPersistMu.RUnlock()
	if !honeypotPersistOn || honeypotPersistDir == "" {
		return ""
	}
	return filepath.Join(honeypotPersistDir, honeypotPersistFilename)
}

// honeypotPersistEnabled 判断持久化是否启用。
func honeypotPersistEnabled() bool {
	honeypotPersistMu.RLock()
	defer honeypotPersistMu.RUnlock()
	return honeypotPersistOn
}

// persistHoneypotState 把当前画像库 + 动态指纹写入磁盘（best-effort）。
// 在 rememberHoneypotProfile 聚合后（锁外）调用——不阻断识别，失败静默。
func persistHoneypotState() {
	if !honeypotPersistEnabled() {
		return
	}
	if path := honeypotPersistPath(); path != "" {
		_ = saveHoneypotStateFile(path)
	}
}

// snapshotHoneypotState 生成当前状态快照（画像库 + 动态指纹元数据）。
func snapshotHoneypotState() *honeypotPersistState {
	// 画像库快照（profileMu）
	profileMu.Lock()
	profiles := make(map[string]*HoneypotProfile, len(profileRegistry))
	for k, v := range profileRegistry {
		cp := *v
		profiles[k] = &cp
	}
	profileMu.Unlock()

	// 动态指纹快照（fingerprintMu）——只序列化动态（fp-learned-*），内置跳过。
	fingerprintMu.RLock()
	var dyn []honeypotPersistFp
	for _, id := range fingerprintOrder {
		if builtinFingerprintIDs[id] {
			continue
		}
		d, ok := fingerprintDefs[id]
		if !ok || d.Persist == nil {
			continue
		}
		dyn = append(dyn, honeypotPersistFp{
			ID:         d.ID,
			Kind:       d.Persist.Kind,
			Honeypot:   d.Honeypot,
			Class:      d.Class,
			Confidence: d.Confidence,
			Prefix:     d.Persist.Prefix,
			Name:       d.Persist.Name,
			Honeypots:  d.Persist.Honeypots,
			Sources:    d.Persist.Sources,
			Hits:       d.Persist.Hits,
		})
	}
	fingerprintMu.RUnlock()

	return &honeypotPersistState{
		Version:  honeypotPersistStateVersion,
		SavedAt:  time.Now().Unix(),
		Profiles: profiles,
		Dynamic:  dyn,
	}
}

// saveHoneypotStateFile 原子写状态到 path（临时文件 + rename）。
// 返回 error（测试可断言）；persist 路径忽略 error（best-effort）。
func saveHoneypotStateFile(path string) error {
	st := snapshotHoneypotState()
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, b, 0o600)
}

// loadHoneypotStateFile 从 path 加载状态（best-effort：缺失/损坏返回 nil，不阻断启动）。
// 加载画像库 + 重建动态指纹（Match 闭包由元数据确定性重建）。幂等可重复调用。
func loadHoneypotStateFile(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // 首次启动：无状态可加载
		}
		return err
	}
	var st honeypotPersistState
	if err := json.Unmarshal(b, &st); err != nil {
		return err // 损坏文件：忽略（不阻断，下次命中覆盖写回）
	}

	// 载入画像库（有界：最多 profileMax 条，防恶意文件撑爆）。
	profileMu.Lock()
	for sha, p := range st.Profiles {
		if p == nil || sha == "" {
			continue
		}
		if p.SHA256 == "" {
			p.SHA256 = sha
		}
		if _, exists := profileRegistry[sha]; !exists && len(profileRegistry) < profileMax {
			profileRegistry[sha] = p
		}
	}
	profileMu.Unlock()

	// 载入动态指纹：重建 Match 闭包并注册（注册表有界淘汰由 RegisterFingerprint 处理）。
	for _, fp := range st.Dynamic {
		def, ok := rebuildDynamicFingerprint(fp)
		if !ok {
			continue
		}
		learnedDynamicIDs[def.ID] = true // 防重复：已学，后续 maybeLearn 不再注册
		RegisterFingerprint(def)
	}
	return nil
}

// rebuildDynamicFingerprint 从持久化元数据重建动态指纹（Match 闭包 + Describe）。
// 确定性重建：sha_prefix → sha256 前缀比较；name_pattern → 文件名比较。
// 未知 kind / 缺参数返回 false（跳过）。
func rebuildDynamicFingerprint(fp honeypotPersistFp) (HoneypotFingerprintDef, bool) {
	switch fp.Kind {
	case "sha_prefix":
		if len(fp.Prefix) < dynamicLearnShaPrefixLen {
			return HoneypotFingerprintDef{}, false
		}
		prefix := fp.Prefix
		def := HoneypotFingerprintDef{
			ID: "fp-learned-sha:" + prefix, Honeypot: fp.Honeypot,
			Class: fp.Class, Confidence: fp.Confidence,
			Persist: &HoneypotFingerprintPersist{
				Kind: "sha_prefix", Prefix: prefix,
				Honeypots: fp.Honeypots, Sources: fp.Sources, Hits: fp.Hits,
			},
			Match: func(data []byte, filename string) bool {
				if len(data) == 0 {
					return false
				}
				sum := sha256.Sum256(data)
				return hex.EncodeToString(sum[:])[:dynamicLearnShaPrefixLen] == prefix
			},
			Describe: func() string {
				return describeLearnedSHA(prefix, fp.Sources, fp.Hits)
			},
		}
		return def, true
	case "name_pattern":
		if fp.Name == "" {
			return HoneypotFingerprintDef{}, false
		}
		base := strings.ToLower(fp.Name)
		def := HoneypotFingerprintDef{
			ID: "fp-learned-name:" + base, Honeypot: fp.Honeypot,
			Class: fp.Class, Confidence: fp.Confidence,
			Persist: &HoneypotFingerprintPersist{
				Kind: "name_pattern", Name: base,
				Honeypots: fp.Honeypots, Sources: fp.Sources, Hits: fp.Hits,
			},
			Match: func(data []byte, filename string) bool {
				return strings.EqualFold(filepath.Base(filename), base)
			},
			Describe: func() string {
				return describeLearnedName(base, fp.Sources)
			},
		}
		return def, true
	default:
		return HoneypotFingerprintDef{}, false
	}
}

// writeFileAtomic 原子写：写临时文件后 rename 覆盖（Windows MoveFileEx 支持替换目标）。
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
