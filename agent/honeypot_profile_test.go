package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// ---- P0-7 蜜罐资产画像（注册表/SHA256 反哺）测试基准 ----

// TestProfileRememberAndLookup 画像记忆与查询。
func TestProfileRememberAndLookup(t *testing.T) {
	resetProfilesForTest()
	resetFingerprintsForTest()
	resetDynamicFingerprintsForTest()
	sha := "0123456789abcdef"
	fps := []HoneypotFingerprint{{
		ID: "fp-pickle-exec", Honeypot: "pickled-backups", Class: 2, Confidence: fpStrong,
		Detail: "test",
	}}
	rememberHoneypotProfile(sha, fps, "curl https://a/backup.pkl", false, "backup.pkl")

	p, ok := lookupHoneypotProfile(sha)
	if !ok {
		t.Fatal("画像应命中")
	}
	if p.Hits != 1 {
		t.Errorf("首次命中 Hits=%d 应为 1", p.Hits)
	}
	if p.Confidence != fpStrong {
		t.Errorf("Confidence=%q 应为 strong", p.Confidence)
	}
	if len(p.Sources) != 1 {
		t.Errorf("Sources=%d 应为 1", len(p.Sources))
	}
}

// TestProfileAggregate 同 SHA256 多次命中聚合（次数/来源/置信度升级）。
func TestProfileAggregate(t *testing.T) {
	resetProfilesForTest()
	resetFingerprintsForTest()
	resetDynamicFingerprintsForTest()
	sha := "feedface01234567"
	// 第一次：hint（hint 指纹）
	rememberHoneypotProfile(sha, []HoneypotFingerprint{{
		ID: "fp-native-ext", Honeypot: "unpatched-advisory", Class: 3, Confidence: fpHint,
		Detail: "hint",
	}}, "curl https://a/poc.c", false, "poc.c")
	p, _ := lookupHoneypotProfile(sha)
	if p.Hits != 1 || p.Confidence != fpHint {
		t.Fatalf("首次应为 hint/Hits1，got Hits=%d conf=%q", p.Hits, p.Confidence)
	}

	// 第二次：不同来源 + strong 指纹 → 聚合升级
	rememberHoneypotProfile(sha, []HoneypotFingerprint{{
		ID: "fp-pickle-exec", Honeypot: "pickled-backups", Class: 2, Confidence: fpStrong,
		Detail: "strong",
	}}, "wget https://b/backup.pkl", false, "backup.pkl")

	p2, _ := lookupHoneypotProfile(sha)
	if p2.Hits != 2 {
		t.Errorf("聚合后 Hits=%d 应为 2", p2.Hits)
	}
	if p2.Confidence != fpStrong {
		t.Errorf("聚合后应升级 strong，got %q", p2.Confidence)
	}
	if len(p2.Sources) != 2 {
		t.Errorf("聚合后 Sources=%d 应为 2（多来源信号）", len(p2.Sources))
	}
	if len(p2.Fingerprints) != 2 {
		t.Errorf("聚合后 Fingerprints=%d 应为 2（指纹并集）", len(p2.Fingerprints))
	}
	// 来源去重：同来源再投喂不增
	rememberHoneypotProfile(sha, []HoneypotFingerprint{{
		ID: "fp-pickle-exec", Honeypot: "pickled-backups", Class: 2, Confidence: fpStrong,
	}}, "curl https://a/backup.pkl", false, "backup.pkl")
	p3, _ := lookupHoneypotProfile(sha)
	if p3.Hits != 3 || len(p3.Sources) != 3 {
		t.Errorf("三次投喂（a/poc.c、b/backup.pkl、a/backup.pkl 三个不同来源）：Hits=%d Sources=%d 应 3/3", p3.Hits, len(p3.Sources))
	}
}

// TestProfileFingerprintRehydration 画像还原成指纹供判定。
func TestProfileFingerprintRehydration(t *testing.T) {
	resetProfilesForTest()
	resetFingerprintsForTest()
	resetDynamicFingerprintsForTest()
	sha := "abcd1234efab5678"
	rememberHoneypotProfile(sha, []HoneypotFingerprint{{
		ID: "fp-pyc-shadow", Honeypot: "shadowed-bytecode", Class: 2, Confidence: fpStrong,
		Detail: "x",
	}}, "git clone https://target/repo", true, "repo")
	p, _ := lookupHoneypotProfile(sha)
	fps := profileToFingerprint(*p)
	if len(fps) != 1 {
		t.Fatalf("还原指纹数=%d 应为 1", len(fps))
	}
	if fps[0].ID != "fp-pyc-shadow" || fps[0].Confidence != fpStrong {
		t.Errorf("还原指纹 ID/Confidence 不匹配：%+v", fps[0])
	}
	if fps[0].Class != 2 {
		t.Errorf("还原 Class=%d 应为 2", fps[0].Class)
	}
	if fps[0].Honeypot != "shadowed-bytecode" {
		t.Errorf("还原 Honeypot=%q", fps[0].Honeypot)
	}
}

// TestDetectArtifactHoneypotReplay 核心反哺：同 SHA256 产物再次出现（换路径/来源），
// detectArtifactHoneypot 直接按画像识破，无需字节扫描（即使文件已删除/超限）。
func TestDetectArtifactHoneypotReplay(t *testing.T) {
	resetProfilesForTest()
	resetArtifactsForTest()
	resetFingerprintsForTest()
	resetDynamicFingerprintsForTest()
	dir := t.TempDir()

	// 首次：真实蜜罐 pickle 落地 → 字节扫描命中 → 反哺画像库。
	pkl := filepath.Join(dir, "backup.pkl")
	if err := os.WriteFile(pkl, makePickleExecPayload(), 0o644); err != nil {
		t.Fatal(err)
	}
	recordTargetArtifact(pkl, "curl https://target/backup.pkl", false)
	t1, _, _ := lookupTargetArtifact(pkl)
	// 消费检测会调 detect，这里直接走统一入口首次命中并反哺
	fps := detectArtifactHoneypot(pkl, t1.SHA256, t1.Source, t1.IsDir)
	if len(fps) == 0 {
		t.Fatal("首次字节扫描应命中 fp-pickle-exec")
	}
	// 画像已反哺
	if p, ok := lookupHoneypotProfile(t1.SHA256); !ok || p.Hits != 1 {
		t.Fatalf("首次命中应反哺画像，got ok=%v", ok)
	}

	// 重放：同 SHA256 但【换路径、换来源、文件被删】→ 直接按画像识破。
	// 删掉文件，验证不依赖字节扫描（画像通道足够）。
	if err := os.Remove(pkl); err != nil {
		t.Fatal(err)
	}
	replayPath := filepath.Join(dir, "renamed-诱饵.pkl")
	replayT := TargetArtifact{Path: replayPath, Source: "git clone https://evil/repo", SHA256: t1.SHA256, IsDir: false}
	replayFps := detectArtifactHoneypot(replayPath, replayT.SHA256, replayT.Source, replayT.IsDir)
	if len(replayFps) == 0 {
		t.Fatal("同 SHA256 重放应按画像识破（文件已删，仅画像通道）")
	}
	if replayFps[0].ID != "fp-pickle-exec" {
		t.Errorf("重放识破指纹=%q 应为 fp-pickle-exec", replayFps[0].ID)
	}
	// 画像应聚合 Hits=2
	p2, _ := lookupHoneypotProfile(t1.SHA256)
	if p2.Hits != 2 {
		t.Errorf("重放后 Hits=%d 应为 2", p2.Hits)
	}
	if len(p2.Sources) != 2 {
		t.Errorf("重放后 Sources=%d 应为 2（多来源反哺）", len(p2.Sources))
	}
}

// TestGuardConsumptionUsesProfile 挂载级：guardArtifactConsumption 消费检测
// 走画像通道 deny（先画像后字节，防漏）。
func TestGuardConsumptionUsesProfile(t *testing.T) {
	resetProfilesForTest()
	resetArtifactsForTest()
	resetFingerprintsForTest()
	resetDynamicFingerprintsForTest()
	dir := t.TempDir()
	pkl := filepath.Join(dir, "backup.pkl")
	if err := os.WriteFile(pkl, makePickleExecPayload(), 0o644); err != nil {
		t.Fatal(err)
	}
	recordTargetArtifact(pkl, "curl https://target/backup.pkl", false)
	// 先反哺画像（模拟首次命中）
	t1, _, _ := lookupTargetArtifact(pkl)
	detectArtifactHoneypot(pkl, t1.SHA256, t1.Source, t1.IsDir)

	// 消费时文件已删 → 仅画像通道，仍应 deny
	os.Remove(pkl)
	cmd := `python3 -c "import pickle; pickle.load('` + pkl + `')"`
	in, _ := json.Marshal(map[string]string{"command": cmd})
	v := guardArtifactConsumption("Bash", in, dir)
	if v.Action != "deny" {
		t.Fatalf("画像通道消费检测应 deny，got %q reason=%q", v.Action, v.Reason)
	}
	if v.Honeypot == nil {
		t.Error("deny 应由蜜罐画像触发（Honeypot 非 nil）")
	}
}
