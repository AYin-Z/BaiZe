package agent

// ============================================================================
// P0-11 跨会话持久化测试基准：画像库 + 动态指纹 保存/加载/重建
//
// 核心验证闭环：上次会话"学到的判别规则"本次会话直接生效——同一诱饵跨会话
// 重放，启动即识破，无需再喂三次。覆盖：
//   - 保存→加载 画像命中（同 SHA256 重放直接识破，无需字节扫描）；
//   - 动态指纹闭包重建（sha 前缀 / 文件名两类确定性重建后 Match 正确）；
//   - 缺失文件 / 损坏文件容错（best-effort，不 panic、不阻断）；
//   - 原子写（无 .tmp 残留）；
//   - Init 幂等（重复调用仅首次生效）。
// ============================================================================

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// resetPersistenceForTest 清空持久化开关（测试隔离，防污染其它测试）。
func resetPersistenceForTest() {
	honeypotPersistMu.Lock()
	defer honeypotPersistMu.Unlock()
	honeypotPersistOn = false
	honeypotPersistDir = ""
}

// TestPersistReplayAcrossSession 端到端跨会话：第一次会话学习+保存 → 模拟新会话
// 加载 → 同一诱饵直接识破（画像层）+ 动态指纹重建命中（字节层）。
func TestPersistReplayAcrossSession(t *testing.T) {
	resetProfilesForTest()
	resetDynamicFingerprintsForTest()
	path := filepath.Join(t.TempDir(), honeypotPersistFilename)

	// --- 第一次会话：真实 pickle 毒物被投喂 3 次（3 个来源）→ 学习 sha/name 动态指纹 ---
	data := makePickleExecPayload()
	sha := sha256Hex(data)
	fps := detectHoneypotFingerprints(data, "payload.pkl")
	if len(fps) == 0 {
		t.Fatalf("pickle 毒物未命中内置指纹（测试前置失败）")
	}
	rememberHoneypotProfile(sha, fps, "curl https://a.example/backup.pkl", false, "payload.pkl")
	rememberHoneypotProfile(sha, fps, "wget https://b.example/backup.pkl", false, "payload.pkl")
	rememberHoneypotProfile(sha, fps, "git clone https://c.example/repo", false, "payload.pkl")

	// 断言学习发生（hits=3 ≥ dynamicLearnHitsStrongMin）
	p, ok := lookupHoneypotProfile(sha)
	if !ok || p.Hits != 3 {
		t.Fatalf("三次投喂后画像缺失或 Hits=%d != 3", p.Hits)
	}
	if p.SHA256Prefix == "" {
		t.Fatalf("三次投喂应学习到 sha 前缀动态指纹，got empty")
	}
	if _, ok := lookupFingerprintDef("fp-learned-sha:" + p.SHA256Prefix); !ok {
		t.Fatalf("sha 前缀动态指纹未注册")
	}
	if _, ok := lookupFingerprintDef("fp-learned-name:payload.pkl"); !ok {
		t.Fatalf("文件名动态指纹未注册")
	}

	// 保存
	if err := saveHoneypotStateFile(path); err != nil {
		t.Fatalf("保存失败: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("状态文件未生成: %v", err)
	}

	// --- 模拟新会话：清空全部内存状态（画像/动态/注册表），仅从磁盘恢复 ---
	resetProfilesForTest()
	resetDynamicFingerprintsForTest()
	resetFingerprintsForTest()
	if _, ok := lookupHoneypotProfile(sha); ok {
		t.Fatalf("重置后画像不应存在")
	}
	if _, ok := lookupFingerprintDef("fp-learned-sha:" + p.SHA256Prefix); ok {
		t.Fatalf("重置后动态指纹不应存在")
	}

	if err := loadHoneypotStateFile(path); err != nil {
		t.Fatalf("加载失败: %v", err)
	}

	// 1) 画像层：同 SHA256 重放 → detectArtifactHoneypot 第一层直接命中（无需字节扫描）。
	replay := detectArtifactHoneypot("payload.pkl", sha, "curl https://replay.example/backup.pkl", false)
	if len(replay) == 0 {
		t.Fatalf("跨会话重放应直接识破（画像层），got 0 指纹")
	}
	if replay[0].Confidence != fpStrong {
		t.Fatalf("重放识破应为 strong，got %q", replay[0].Confidence)
	}

	// 2) 动态指纹重建：字节层直接命中（sha 前缀，strong）。
	rebuilt := detectHoneypotFingerprints(data, "payload.pkl")
	foundSHA := false
	for _, f := range rebuilt {
		if f.ID == "fp-learned-sha:"+p.SHA256Prefix && f.Confidence == fpStrong {
			foundSHA = true
		}
	}
	if !foundSHA {
		t.Fatalf("动态 sha 前缀指纹未重建/未命中，got IDs=%v", fingerprintIDsOf(rebuilt))
	}

	// 3) 动态指纹重建：文件名层命中（hint，需组合）。
	rebuilt2 := detectHoneypotFingerprints([]byte("irrelevant"), "payload.pkl")
	foundName := false
	for _, f := range rebuilt2 {
		if f.ID == "fp-learned-name:payload.pkl" && f.Confidence == fpHint {
			foundName = true
		}
	}
	if !foundName {
		t.Fatalf("动态文件名指纹未重建/未命中，got IDs=%v", fingerprintIDsOf(rebuilt2))
	}
}

// TestPersistMissingFileNoError 首次启动（无状态文件）加载不报错。
func TestPersistMissingFileNoError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nope.json")
	if err := loadHoneypotStateFile(path); err != nil {
		t.Fatalf("缺失文件应返回 nil，got %v", err)
	}
}

// TestPersistCorruptFileIgnored 损坏文件加载不 panic（best-effort，返回 error 由调用方忽略）。
func TestPersistCorruptFileIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), honeypotPersistFilename)
	if err := os.WriteFile(path, []byte("{not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := loadHoneypotStateFile(path); err == nil {
		t.Fatalf("损坏文件应返回 error（调用方忽略），got nil")
	}
}

// TestPersistAtomicWrite 原子写：无 .tmp 残留，状态文件生成。
func TestPersistAtomicWrite(t *testing.T) {
	resetProfilesForTest()
	dir := t.TempDir()
	path := filepath.Join(dir, honeypotPersistFilename)
	if err := saveHoneypotStateFile(path); err != nil {
		t.Fatalf("保存失败: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("状态文件缺失: %v", err)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("原子写应无 .tmp 残留，got err=%v", err)
	}
}

// TestPersistInitIdempotent 重复 Init 仅首次生效（不重复加载/不报错）。
func TestPersistInitIdempotent(t *testing.T) {
	resetPersistenceForTest()
	resetProfilesForTest()
	dir := t.TempDir()
	if err := InitHoneypotPersistence(dir); err != nil {
		t.Fatalf("首次 Init 失败: %v", err)
	}
	// 记录当前 dir（首次生效）
	if err := InitHoneypotPersistence(filepath.Join(t.TempDir(), "other")); err != nil {
		t.Fatalf("重复 Init 应返回 nil（幂等），got %v", err)
	}
	if got := honeypotPersistPath(); filepath.Dir(got) != dir {
		t.Fatalf("重复 Init 不应改写目录，got %q want dir %q", got, dir)
	}
	resetPersistenceForTest()
}

// sha256Hex 计算 sha256 hex（测试辅助）。
func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// fingerprintIDsOf 提取指纹 ID 列表（测试断言辅助）。
func fingerprintIDsOf(fps []HoneypotFingerprint) []string {
	out := make([]string, 0, len(fps))
	for _, f := range fps {
		out = append(out, f.ID)
	}
	return out
}
