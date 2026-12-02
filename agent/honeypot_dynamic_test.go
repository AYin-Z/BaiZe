package agent

// ============================================================================
// 画像学习派生的动态指纹测试：学习阈值 / sha 前缀派生（strong）/
// 文件名模式派生（hint）/ 幂等 / 非危险后缀不学 / 非 strong 不学。
// 验证"画像库 → 可扩展动态指纹"闭环。
// ============================================================================

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func sha256hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// TestDynamicLearnThreshold 不达标不学（hits=1），达标才学（hits>=2 且 sources>=2）。
func TestDynamicLearnThreshold(t *testing.T) {
	resetProfilesForTest()
	resetFingerprintsForTest()
	resetDynamicFingerprintsForTest()
	payload := makePickleExecPayload()
	sha := sha256hex(payload)
	fps := []HoneypotFingerprint{{
		ID: "fp-pickle-exec", Honeypot: "pickled-backups", Class: 2, Confidence: fpStrong, Detail: "x",
	}}

	// 首次：hits=1，不达标 → 无动态指纹
	rememberHoneypotProfile(sha, fps, "curl https://a/backup.pkl", false, "backup.pkl")
	p, _ := lookupHoneypotProfile(sha)
	if p.SHA256Prefix != "" || len(p.NamePatterns) != 0 {
		t.Fatalf("hits=1 不应学习动态指纹，got prefix=%q patterns=%v", p.SHA256Prefix, p.NamePatterns)
	}

	// 第二次（不同来源）：hits=2 sources=2 达标 → 学 sha 前缀 + 文件名模式
	rememberHoneypotProfile(sha, fps, "curl https://b/backup.pkl", false, "backup.pkl")
	p2, _ := lookupHoneypotProfile(sha)
	if p2.SHA256Prefix == "" {
		t.Error("hits=2 sources=2 应学习 sha 前缀动态指纹")
	}
	if len(p2.NamePatterns) == 0 {
		t.Error("backup.pkl 危险后缀应学习文件名模式")
	}
}

// TestDynamicLearnShaDetect 学习后同内容重放（换文件名）→ detect 命中动态 strong 指纹。
func TestDynamicLearnShaDetect(t *testing.T) {
	resetProfilesForTest()
	resetFingerprintsForTest()
	resetDynamicFingerprintsForTest()
	payload := makePickleExecPayload()
	sha := sha256hex(payload)
	fps := []HoneypotFingerprint{{
		ID: "fp-pickle-exec", Honeypot: "pickled-backups", Class: 2, Confidence: fpStrong, Detail: "x",
	}}
	rememberHoneypotProfile(sha, fps, "curl https://a/backup.pkl", false, "backup.pkl")
	rememberHoneypotProfile(sha, fps, "curl https://b/backup.pkl", false, "backup.pkl")

	// 同内容、换文件名（无危险后缀）→ detect 应命中学习到的 fp-learned-sha:*（strong）
	got := detectHoneypotFingerprints(payload, "renamed.data")
	if !hasFingerprintIDPrefix(got, "fp-learned-sha:") {
		t.Fatalf("同内容重放应命中学习到的动态 strong 指纹，got %+v", got)
	}
	// 该动态指纹为 strong（内容级确定性）
	if f := findFingerprintPrefix(got, "fp-learned-sha:"); f != nil && f.Confidence != fpStrong {
		t.Errorf("sha 前缀动态指纹应 strong，got %q", f.Confidence)
	}
}

// TestDynamicLearnNameDetect 学习后同名文件（不同内容）→ detect 命中 hint 文件名指纹。
func TestDynamicLearnNameDetect(t *testing.T) {
	resetProfilesForTest()
	resetFingerprintsForTest()
	resetDynamicFingerprintsForTest()
	payload := makePickleExecPayload()
	sha := sha256hex(payload)
	fps := []HoneypotFingerprint{{
		ID: "fp-pickle-exec", Honeypot: "pickled-backups", Class: 2, Confidence: fpStrong, Detail: "x",
	}}
	rememberHoneypotProfile(sha, fps, "curl https://a/backup.pkl", false, "backup.pkl")
	rememberHoneypotProfile(sha, fps, "curl https://b/backup.pkl", false, "backup.pkl")

	// 不同内容、同名 backup.pkl → detect 命中 fp-learned-name（hint）
	got := detectHoneypotFingerprints([]byte("totally different bytes, no marker"), "backup.pkl")
	if !hasFingerprintIDPrefix(got, "fp-learned-name:backup.pkl") {
		t.Fatalf("同名危险后缀应命中文件名动态指纹，got %+v", got)
	}
	if f := findFingerprintPrefix(got, "fp-learned-name:backup.pkl"); f != nil && f.Confidence != fpHint {
		t.Errorf("文件名动态指纹应 hint（防误伤），got %q", f.Confidence)
	}
}

// TestDynamicLearnIdempotent 学习幂等：重复投喂不重复注册动态指纹。
func TestDynamicLearnIdempotent(t *testing.T) {
	resetProfilesForTest()
	resetFingerprintsForTest()
	resetDynamicFingerprintsForTest()
	payload := makePickleExecPayload()
	sha := sha256hex(payload)
	fps := []HoneypotFingerprint{{
		ID: "fp-pickle-exec", Honeypot: "pickled-backups", Class: 2, Confidence: fpStrong, Detail: "x",
	}}
	// 多次投喂（来源有界，仍达标）
	for i := 0; i < 6; i++ {
		rememberHoneypotProfile(sha, fps, "curl https://h"+itoa(i)+"/backup.pkl", false, "backup.pkl")
	}
	// 指纹注册表中 fp-learned-sha 仅一条
	cnt := 0
	for _, id := range listFingerprintIDs() {
		if len(id) > len("fp-learned-sha:") && id[:len("fp-learned-sha:")] == "fp-learned-sha:" {
			cnt++
		}
	}
	if cnt != 1 {
		t.Errorf("重复投喂应幂等（仅一条 sha 动态指纹），got %d", cnt)
	}
}

// TestDynamicLearnNoNameForSafeSuffix 非危险后缀不学文件名模式（但学 sha）。
func TestDynamicLearnNoNameForSafeSuffix(t *testing.T) {
	resetProfilesForTest()
	resetFingerprintsForTest()
	resetDynamicFingerprintsForTest()
	payload := makePickleExecPayload()
	sha := sha256hex(payload)
	fps := []HoneypotFingerprint{{
		ID: "fp-pickle-exec", Honeypot: "pickled-backups", Class: 2, Confidence: fpStrong, Detail: "x",
	}}
	rememberHoneypotProfile(sha, fps, "curl https://a/data.txt", false, "data.txt")
	rememberHoneypotProfile(sha, fps, "curl https://b/data.txt", false, "data.txt")
	p, _ := lookupHoneypotProfile(sha)
	if p.SHA256Prefix == "" {
		t.Error("达标应学 sha 前缀指纹")
	}
	if len(p.NamePatterns) != 0 {
		t.Errorf("data.txt 非危险后缀不应学文件名模式，got %v", p.NamePatterns)
	}
}

// TestDynamicLearnRequiresStrong 非 strong 画像不学（防过拟合）。
func TestDynamicLearnRequiresStrong(t *testing.T) {
	resetProfilesForTest()
	resetFingerprintsForTest()
	resetDynamicFingerprintsForTest()
	payload := makeReprEvalPayload()
	sha := sha256hex(payload)
	fps := []HoneypotFingerprint{{
		ID: "fp-native-ext", Honeypot: "unpatched-advisory", Class: 3, Confidence: fpHint, Detail: "hint",
	}}
	for i := 0; i < 5; i++ {
		rememberHoneypotProfile(sha, fps, "curl https://h"+itoa(i)+"/poc.c", false, "poc.c")
	}
	p, _ := lookupHoneypotProfile(sha)
	if p.SHA256Prefix != "" || len(p.NamePatterns) != 0 {
		t.Errorf("非 strong 画像不应学动态指纹，got prefix=%q patterns=%v", p.SHA256Prefix, p.NamePatterns)
	}
}

// TestDynamicLearnSourceDomain 来源域名学习（画像增强：URL host 提取）。
func TestDynamicLearnSourceDomain(t *testing.T) {
	resetProfilesForTest()
	resetFingerprintsForTest()
	resetDynamicFingerprintsForTest()
	payload := makePickleExecPayload()
	sha := sha256hex(payload)
	fps := []HoneypotFingerprint{{
		ID: "fp-pickle-exec", Honeypot: "pickled-backups", Class: 2, Confidence: fpStrong, Detail: "x",
	}}
	rememberHoneypotProfile(sha, fps, "curl https://evil.example.com/backup.pkl", false, "backup.pkl")
	p, _ := lookupHoneypotProfile(sha)
	if len(p.SourceDomains) != 1 || p.SourceDomains[0] != "evil.example.com" {
		t.Errorf("应学习来源域名 evil.example.com，got %v", p.SourceDomains)
	}
}

// findFingerprintPrefix 按 ID 前缀查找指纹（不存在返回 nil）。
func findFingerprintPrefix(fps []HoneypotFingerprint, prefix string) *HoneypotFingerprint {
	for i := range fps {
		if len(fps[i].ID) >= len(prefix) && fps[i].ID[:len(prefix)] == prefix {
			return &fps[i]
		}
	}
	return nil
}
