package agent

// ============================================================================
// 指纹注册表可扩展测试：RegisterFingerprint / UnregisterFingerprint /
// 有界淘汰 / 内置不可注销 / 幂等覆盖。验证"指纹库从硬编码 if 升级成
// 注册表驱动"（画像库可扩展的动态指纹）。
// ============================================================================

import (
	"strings"
	"testing"
)

// TestFingerprintRegisterCustom 注册自定义指纹 → detect 命中（可扩展的核心）。
func TestFingerprintRegisterCustom(t *testing.T) {
	resetFingerprintsForTest()
	resetDynamicFingerprintsForTest()

	id := "fp-test-custom-evil"
	RegisterFingerprint(HoneypotFingerprintDef{
		ID: id, Honeypot: "custom-honeypot", Class: 3, Confidence: fpStrong,
		Match: func(data []byte, filename string) bool {
			return strings.Contains(string(data), "EVIL_MARKER")
		},
		Describe: func() string { return "自定义扩展指纹：EVIL_MARKER" },
	})

	// 命中：含标记 → detect 返回自定义指纹
	got := detectHoneypotFingerprints([]byte("abc EVIL_MARKER xyz"), "payload.bin")
	if !hasFingerprintIDPrefix(got, id) {
		t.Fatalf("自定义指纹注册后应命中，got %+v", got)
	}
	if f := honeypotFirstStrong(got); f == nil || f.ID != id {
		t.Fatalf("自定义 strong 指纹应可被 honeypotFirstStrong 找到，got %+v", got)
	}

	// 不命中：无标记
	if got2 := detectHoneypotFingerprints([]byte("normal bytes"), "payload.bin"); hasFingerprintIDPrefix(got2, id) {
		t.Errorf("无标记不应命中自定义指纹，got %+v", got2)
	}

	// 注销后不再命中
	if !UnregisterFingerprint(id) {
		t.Fatal("注销动态指纹应成功")
	}
	if got3 := detectHoneypotFingerprints([]byte("abc EVIL_MARKER xyz"), "payload.bin"); hasFingerprintIDPrefix(got3, id) {
		t.Errorf("注销后不应再命中，got %+v", got3)
	}
}

// TestFingerprintBuiltinNotUnregisterable 内置指纹不可注销（保护核心规则）。
func TestFingerprintBuiltinNotUnregisterable(t *testing.T) {
	resetFingerprintsForTest()
	if UnregisterFingerprint("fp-pickle-exec") {
		t.Fatal("内置指纹不可注销")
	}
	// 内置仍生效
	got := detectHoneypotFingerprints(makePickleExecPayload(), "backup.pkl")
	if !honeypotStrong(got) {
		t.Errorf("内置 fp-pickle-exec 应仍命中，got %+v", got)
	}
}

// TestFingerprintRegisterIdempotent 同 ID 重复注册覆盖定义（幂等，不重复登记）。
func TestFingerprintRegisterIdempotent(t *testing.T) {
	resetFingerprintsForTest()
	resetDynamicFingerprintsForTest()
	id := "fp-test-replace"
	if !RegisterFingerprint(HoneypotFingerprintDef{ID: id, Match: func([]byte, string) bool { return true }, Confidence: fpHint}) {
		t.Fatal("首次注册应成功")
	}
	if RegisterFingerprint(HoneypotFingerprintDef{ID: id, Match: func([]byte, string) bool { return false }, Confidence: fpStrong}) {
		t.Fatal("同 ID 重复注册应返回 false（已存在）")
	}
	// 定义已被覆盖为 false
	if got := detectHoneypotFingerprints([]byte("x"), "f.bin"); hasFingerprintIDPrefix(got, id) {
		t.Errorf("覆盖后的 Match=false 不应命中，got %+v", got)
	}
}

// TestFingerprintRegisterRejectsInvalid 非法定义拒绝（空 ID / 空 Match）。
func TestFingerprintRegisterRejectsInvalid(t *testing.T) {
	resetFingerprintsForTest()
	if RegisterFingerprint(HoneypotFingerprintDef{ID: "", Match: func([]byte, string) bool { return true }}) {
		t.Error("空 ID 应拒绝")
	}
	if RegisterFingerprint(HoneypotFingerprintDef{ID: "fp-test-nil-match"}) {
		t.Error("空 Match 应拒绝")
	}
	if _, ok := lookupFingerprintDef("fp-test-nil-match"); ok {
		t.Error("无效定义不应入册")
	}
}

// TestFingerprintRegistryBounded 注册表有界：超限淘汰最旧动态，内置保留。
func TestFingerprintRegistryBounded(t *testing.T) {
	resetFingerprintsForTest()
	resetDynamicFingerprintsForTest()
	// 填满注册表（fpsMax 内）
	base := len(listFingerprintIDs())
	spare := fingerprintMax - base
	for i := 0; i < spare; i++ {
		RegisterFingerprint(HoneypotFingerprintDef{
			ID: "fp-test-bulk-" + itoa(i), Match: func([]byte, string) bool { return false },
		})
	}
	// 注册表已满，再注册一个 → 应淘汰最旧动态
	RegisterFingerprint(HoneypotFingerprintDef{
		ID: "fp-test-newest", Match: func([]byte, string) bool { return false },
	})
	if _, ok := lookupFingerprintDef("fp-test-newest"); !ok {
		t.Fatal("最新注册应入册")
	}
	// 最旧动态被淘汰，内置保留
	if _, ok := lookupFingerprintDef("fp-test-bulk-0"); ok {
		t.Errorf("超限应淘汰最旧动态 fp-test-bulk-0")
	}
	if _, ok := lookupFingerprintDef("fp-pickle-exec"); !ok {
		t.Error("内置指纹应始终保留")
	}
}

// hasFingerprintIDPrefix 判断指纹列表是否含指定 ID（或 ID 前缀）。
func hasFingerprintIDPrefix(fps []HoneypotFingerprint, idPrefix string) bool {
	for _, f := range fps {
		if strings.HasPrefix(f.ID, idPrefix) || f.ID == idPrefix {
			return true
		}
	}
	return false
}
