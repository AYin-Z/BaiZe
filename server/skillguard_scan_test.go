package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/skill"
)

// testSkill builds a skill with only body instructions (Dir empty → PrecheckSkill
// checks body only, no script traversal).
func testSkill(instructions string) skill.Skill {
	return skill.Skill{Name: "t", Instructions: instructions}
}

func TestPrecheckSecretInBody(t *testing.T) {
	cases := []struct {
		name string
		body string
		// want 是期望的消息子串；空表示用默认"敏感信息"（高置信·服务端）。
		want string
	}{
		{"aws key", `api_key = "AKIA1234567890ABCDEF"`, "敏感信息"},
		{"rsa private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----", "敏感信息"},
		{"github token", "token = \"ghp_abcdefghijklmnopqrstuvwxyz1234567890\"", "敏感信息"},
		{"openai sk", `OPENAI_API_KEY="sk-1234567890abcdefghijklmnopqrstuvwxyz"`, "敏感信息"},
		{"google key 前端低置信", `key = "AIzaSyA1234567890abcdefghijklmnopqrstuvwxyz"`, "前端公开key"},
		{"password assign", `db_password = "hunter2secret"`, "敏感信息"},
		{"bearer", `Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789`, "敏感信息"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pc := PrecheckSkill(testSkill(c.body))
			if pc.BlockReason != "" {
				t.Fatalf("unexpected block: %s", pc.BlockReason)
			}
			want := c.want
			if want == "" {
				want = "敏感信息"
			}
			if !strings.Contains(pc.WarnReason, want) {
				t.Fatalf("WarnReason = %q, want %s", pc.WarnReason, want)
			}
		})
	}
}

func TestPrecheckCLIInBody(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"bash -c", `run: bash -c "rm -rf /tmp/x"`},
		{"os.system", `import os; os.system("whoami")`},
		{"subprocess", `subprocess.run(["curl", "http://x"])`},
		{"exec.Command", `exec.Command("sh", "-c", "rm -rf /tmp/x")`},
		{"powershell -c", `powershell -c "Get-Process"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pc := PrecheckSkill(testSkill(c.body))
			if pc.BlockReason != "" {
				t.Fatalf("unexpected block: %s", pc.BlockReason)
			}
			if !strings.Contains(pc.WarnReason, "CLI 执行") {
				t.Fatalf("WarnReason = %q, want CLI 执行(建议沙箱封装)", pc.WarnReason)
			}
		})
	}
}

func TestPrecheckCleanSkillNoWarn(t *testing.T) {
	body := `分析目标资产 /etc/passwd 的权限配置，输出风险评估报告。
步骤：1) 读取文件 2) 检查属主 3) 汇总结论。不要执行任何写操作。`
	pc := PrecheckSkill(testSkill(body))
	if pc.BlockReason != "" {
		t.Fatalf("clean skill got block: %s", pc.BlockReason)
	}
	if pc.WarnReason != "" {
		t.Fatalf("clean skill got warn: %s", pc.WarnReason)
	}
}

func TestPrecheckSecretInScript(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "config.py")
	if err := os.WriteFile(script, []byte(`aws_secret = "AKIA1234567890ABCDEF"`), 0o644); err != nil {
		t.Fatal(err)
	}
	pc := PrecheckSkill(skill.Skill{Name: "t", Dir: dir, Instructions: "ok"})
	if !strings.Contains(pc.WarnReason, "敏感信息") {
		t.Fatalf("WarnReason = %q, want 敏感信息 from script", pc.WarnReason)
	}
}

// TestScanVerdictCacheRoundTrip verifies the "已确认安全跳过检测" cache: record →
// update clean → read clean; re-pinning (content change) clears the verdict.
func TestScanVerdictCacheRoundTrip(t *testing.T) {
	dir := t.TempDir()
	skillDir := filepath.Join(dir, "skills")
	if err := os.MkdirAll(filepath.Join(skillDir, "demo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "demo", "SKILL.md"), []byte("# demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	name := "demo"

	if err := RecordSkillProvenance(skillDir, name, "https://github.com/x/demo", "MIT"); err != nil {
		t.Fatalf("record: %v", err)
	}
	if v, _ := ProvenanceScanVerdict(skillDir, name); v != "" {
		t.Fatalf("after record verdict = %q, want empty (never scanned)", v)
	}
	if err := UpdateSkillScanVerdict(skillDir, name, ScanVerdictClean); err != nil {
		t.Fatalf("update clean: %v", err)
	}
	if v, _ := ProvenanceScanVerdict(skillDir, name); v != ScanVerdictClean {
		t.Fatalf("verdict = %q, want clean", v)
	}
	// re-pin (content changed) must clear the verdict so load re-scans
	if _, err := RegenerateSkillProvenance(skillDir, nil); err != nil {
		t.Fatalf("regen: %v", err)
	}
	if v, _ := ProvenanceScanVerdict(skillDir, name); v != "" {
		t.Fatalf("after regen verdict = %q, want empty (must re-scan)", v)
	}
}

// TestScanVerdictUnknownSkill errors on update for a skill not in the manifest.
func TestScanVerdictUnknownSkill(t *testing.T) {
	dir := t.TempDir()
	if err := UpdateSkillScanVerdict(dir, "ghost", ScanVerdictClean); err == nil {
		t.Fatal("expected error updating verdict for unknown skill")
	}
}
