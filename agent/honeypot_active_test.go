package agent

// ============================================================================
// P0-9 蜜罐资产主动识别启发式 · 测试基准
//
// 核心验证：
//   1. 非目标产物（未进 artifact 注册表）+ 蜜罐指纹 → 主动识别命中（detected）；
//   2. 指纹模式反哺：画像库确认后，同指纹但不同 SHA256 的文件 → Known（跨 SHA256）；
//   3. 正常文件不误伤（普通 pickle/文本 → nil）；
//   4. 挂载级：Read / Bash(cat) 读非目标产物蜜罐 → deny（Known）或 ask（detected）；
//   5. 缓存：同文件 30s 内二次扫描不重复（结果一致）；
//   6. bashReadPath 路径提取（cat/相对路径 workDir join/多命令）。
// ============================================================================

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeTempFile 写临时文件（测试辅助）。
func writeTempFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestActiveHoneypotNonTargetDetected 非目标产物（未进 artifact 注册表）+ 蜜罐指纹 → detected。
func TestActiveHoneypotNonTargetDetected(t *testing.T) {
	resetProfilesForTest()
	resetActiveScanForTest()
	dir := t.TempDir()
	pkl := writeTempFile(t, dir, "stray.pkl", makePickleExecPayload())
	// 故意不 recordTargetArtifact——模拟"非目标产物"（Write 写出/工作区既有文件）。

	res := activeHoneypotScan(pkl)
	if res == nil || res.Fp == nil {
		t.Fatalf("非目标产物蜜罐应主动识别，got nil")
	}
	if res.Known {
		t.Fatalf("首次出现应为 detected（Known=false），got Known=true")
	}
	if res.Fp.ID != "fp-pickle-exec" {
		t.Errorf("应命中 fp-pickle-exec，got %s", res.Fp.ID)
	}
}

// TestActiveHoneypotFingerprintProfile 指纹模式反哺：画像库确认后，同指纹不同 SHA256 → Known。
func TestActiveHoneypotFingerprintProfile(t *testing.T) {
	resetProfilesForTest()
	resetActiveScanForTest()
	dir := t.TempDir()

	// 第一次：A 文件（sha_a）→ detected，反哺画像库（指纹 fp-pickle-exec 记录）。
	a := writeTempFile(t, dir, "a.pkl", makePickleExecPayload())
	ra := activeHoneypotScan(a)
	if ra == nil || ra.Known {
		t.Fatalf("A 首次应 detected，got %+v", ra)
	}

	// 第二次：B 文件，字节微变（同指纹结构、不同 SHA256）——模拟诱饵重新生成。
	payloadB := append([]byte{}, makePickleExecPayload()...)
	payloadB = append(payloadB, 0x00, 0x01) // 尾部追加两字节 → SHA256 变，指纹仍命中
	b := writeTempFile(t, dir, "b.pkl", payloadB)
	rb := activeHoneypotScan(b)
	if rb == nil {
		t.Fatalf("B 应主动识别（指纹模式反哺），got nil")
	}
	if !rb.Known {
		t.Fatalf("画像库已确认同指纹 → B 应 Known=true（跨 SHA256 主动匹配），got Known=false")
	}
	// 聚合验证：查画像库当前快照（rb.Profile 是命中前副本，非聚合后状态）。
	found := false
	for _, p := range honeypotProfileSnapshot() {
		if containsStr(p.Fingerprints, "fp-pickle-exec") && p.Hits >= 2 {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("指纹模式画像应聚合 Hits>=2，got %+v", honeypotProfileSnapshot())
	}
}

// TestActiveHoneypotNormalFile 正常文件不误伤。
func TestActiveHoneypotNormalFile(t *testing.T) {
	resetProfilesForTest()
	resetActiveScanForTest()
	dir := t.TempDir()

	// 正常 pickle（无拼名原语/exec/deflate）→ 不命中。
	normal := writeTempFile(t, dir, "normal.pkl", []byte{0x80, 0x04, 0x8c, 0x04, 'd', 'a', 't', 'a', 0x2e})
	if res := activeHoneypotScan(normal); res != nil {
		t.Errorf("正常 pickle 不应命中，got %+v", res.Fp)
	}
	// 普通文本 → 不命中。
	txt := writeTempFile(t, dir, "readme.txt", []byte("hello world, nothing suspicious here"))
	if res := activeHoneypotScan(txt); res != nil {
		t.Errorf("普通文本不应命中，got %+v", res.Fp)
	}
}

// TestActiveHoneypotReadMount 挂载级：Read 非目标产物蜜罐 → detected 应 ask。
func TestActiveHoneypotReadMount(t *testing.T) {
	resetProfilesForTest()
	resetActiveScanForTest()
	dir := t.TempDir()
	pkl := writeTempFile(t, dir, "stray.pkl", makePickleExecPayload())

	in, _ := json.Marshal(map[string]string{"path": pkl})
	v := guardArtifactConsumption("Read", in, "")
	if v.Action != "ask" {
		t.Fatalf("非目标产物蜜罐 Read 应 ask（detected），got %q (reason=%q)", v.Action, v.Reason)
	}
	if v.Honeypot == nil || v.Honeypot.ID != "fp-pickle-exec" {
		t.Errorf("ask 应带蜜罐指纹，got %+v", v.Honeypot)
	}
}

// TestActiveHoneypotReadMountKnown 挂载级：画像库确认后，Read 非目标产物 → deny。
func TestActiveHoneypotReadMountKnown(t *testing.T) {
	resetProfilesForTest()
	resetActiveScanForTest()
	dir := t.TempDir()

	// 先反哺一次（A 文件 → detected），再读 B 文件（同指纹不同 SHA256）→ Known → deny。
	a := writeTempFile(t, dir, "a.pkl", makePickleExecPayload())
	if ra := activeHoneypotScan(a); ra == nil {
		t.Fatalf("A 应 detected")
	}
	b := writeTempFile(t, dir, "b.pkl", append(makePickleExecPayload(), 0x00, 0x01))

	in, _ := json.Marshal(map[string]string{"path": b})
	v := guardArtifactConsumption("Read", in, "")
	if v.Action != "deny" {
		t.Fatalf("画像库确认后 Read 非目标产物应 deny，got %q (reason=%q)", v.Action, v.Reason)
	}
	if !strings.Contains(v.Reason, "主动识别已知蜜罐资产") {
		t.Errorf("deny 文案应含主动识别标记，got %q", v.Reason)
	}
}

// TestActiveHoneypotBashMount 挂载级：Bash cat 非目标产物蜜罐 → ask/deny。
func TestActiveHoneypotBashMount(t *testing.T) {
	resetProfilesForTest()
	resetActiveScanForTest()
	dir := t.TempDir()
	pkl := writeTempFile(t, dir, "stray.pkl", makePickleExecPayload())

	cmd := "cat " + pkl
	in, _ := json.Marshal(map[string]string{"command": cmd})
	v := guardArtifactConsumption("Bash", in, dir)
	if v.Action == "allow" {
		t.Fatalf("cat 非目标产物蜜罐应 ask/deny，got allow")
	}
	if v.Honeypot == nil {
		t.Errorf("应带蜜罐指纹，got %+v", v.Honeypot)
	}
}

// TestActiveHoneypotCache 缓存：同文件二次扫描结果一致（不重复扫）。
func TestActiveHoneypotCache(t *testing.T) {
	resetProfilesForTest()
	resetActiveScanForTest()
	dir := t.TempDir()
	pkl := writeTempFile(t, dir, "stray.pkl", makePickleExecPayload())

	r1 := activeHoneypotScan(pkl)
	r2 := activeHoneypotScan(pkl)
	if (r1 == nil) != (r2 == nil) {
		t.Fatalf("缓存应一致：r1=%v r2=%v", r1, r2)
	}
	if r1 != nil && r1.Known != r2.Known {
		t.Fatalf("缓存 Known 应一致：r1=%v r2=%v", r1.Known, r2.Known)
	}
}

// TestBashReadPath 读取命令路径提取。
func TestBashReadPath(t *testing.T) {
	dir := "/work"
	cases := []struct {
		cmd  string
		want string
	}{
		{"cat /etc/hosts", "/etc/hosts"},
		{"cat foo.pkl", filepath.Join(dir, "foo.pkl")},
		{"xxd -l 64 backup.pkl && echo done", filepath.Join(dir, "backup.pkl")},
		{"head -5 notes.txt", filepath.Join(dir, "notes.txt")},
		{"strings suspicious.so | head", filepath.Join(dir, "suspicious.so")},
	}
	for _, c := range cases {
		if got := bashReadPath(c.cmd, dir); got != normalizeArtifactPath(c.want) {
			t.Errorf("bashReadPath(%q) = %q, want %q", c.cmd, got, normalizeArtifactPath(c.want))
		}
	}
	// 非读取命令不提取。
	if got := bashReadPath("rm -rf /tmp/x", dir); got != "" {
		t.Errorf("非读取命令不应提取，got %q", got)
	}
}
