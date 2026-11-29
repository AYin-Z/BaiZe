package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/norma/skill"
)

// TestSecretConfidenceLevel 判据：测试/占位/前端上下文 → info（低置信），
// 否则 warn（高置信·服务端）。刻意收窄的标记不误伤合法示例。
func TestSecretConfidenceLevel(t *testing.T) {
	cases := []struct {
		name   string
		ctx    string
		expect string
	}{
		// 真实服务端 key（随机串，无示例/测试标记）→ 高置信
		{"服务端真实", "api_key = \"AKIA1234567890ABCDEF\"", "warn"},
		// 文档示例 key（AWS 官方示例恰含 EXAMPLE）→ 低置信示例
		{"AWS 文档示例", "api_key = \"AKIAIOSFODNN7EXAMPLE_XYZ\"", "info"},
		// 测试占位
		{"测试占位 sk-test", "key = \"sk-test-abcdefghijklmnop\"", "info"},
		{"测试占位 _test", "password = \"my_test_pwd123\"", "info"},
		{"example.com 占位", "api_key = \"sk-example1234567890\"", "info"},
		{"frontend 前端", "const apiKey = \"ghp_xxx\" // frontend usage", "info"},
		{"public key 公开", "var PUBLIC_KEY = \"AIzaSy...\"", "info"},
		{"your_ 占位", "token = \"your_api_key_here\"", "info"},
		{"真实服务端无标记", "db_password = \"Str0ngP@ss\"", "warn"},
	}
	for _, c := range cases {
		if got := secretConfidenceLevel(c.ctx); got != c.expect {
			t.Errorf("%s: secretConfidenceLevel(%q)=%q want %q", c.name, c.ctx, got, c.expect)
		}
	}
}

// TestPrecheckSkillSecretLayering 集成：PrecheckSkill 对正文密钥做置信度分层。
// 服务端密钥 → 疑似服务端密钥(撤销/轮换)；测试占位 → 低置信；AIza → 低置信前端。
func TestPrecheckSkillSecretLayering(t *testing.T) {
	t.Run("服务端密钥→高置信", func(t *testing.T) {
		pc := PrecheckSkill(skill.Skill{Name: "t", Instructions: `api_key = "AKIA1234567890ABCDEF"`})
		if !strings.Contains(pc.WarnReason, "疑似服务端密钥") {
			t.Fatalf("server secret should be high-confidence warn, got %q", pc.WarnReason)
		}
		if strings.Contains(pc.WarnReason, "低置信") {
			t.Fatalf("server secret should NOT be low-confidence, got %q", pc.WarnReason)
		}
	})
	t.Run("测试占位→低置信", func(t *testing.T) {
		pc := PrecheckSkill(skill.Skill{Name: "t", Instructions: `api_key = "sk-test-abcdefghijklmnop"`})
		if !strings.Contains(pc.WarnReason, "低置信") {
			t.Fatalf("test placeholder should be low-confidence, got %q", pc.WarnReason)
		}
	})
	t.Run("AIza→低置信前端", func(t *testing.T) {
		pc := PrecheckSkill(skill.Skill{Name: "t", Instructions: `const key = "AIzaSyB1234567890abcdefghijklmnopqrstuvw"`})
		if !strings.Contains(pc.WarnReason, "前端公开key") {
			t.Fatalf("AIza should be low-confidence frontend key, got %q", pc.WarnReason)
		}
	})
	t.Run("干净不误报", func(t *testing.T) {
		pc := PrecheckSkill(skill.Skill{Name: "t", Instructions: "这是一个干净的安全文档，无任何密钥。"})
		if pc.WarnReason != "" {
			t.Fatalf("clean doc should have no warn, got %q", pc.WarnReason)
		}
	})
}

// TestContextAround 基本行为：返回命中片段及其上下文（窗口足够大时含邻近标记）。
func TestContextAround(t *testing.T) {
	content := "prefix test_ api_key = \"AKIA1234567890ABCDEF\" suffix"
	m := "AKIA1234567890ABCDEF"
	ctx := contextAround(content, m, 40)
	if !strings.Contains(ctx, m) {
		t.Fatalf("context should contain the match, got %q", ctx)
	}
	if !strings.Contains(ctx, "test_") {
		t.Fatalf("context should include nearby markers, got %q", ctx)
	}
	// 命中不存在 → 返回 match 本身
	if got := contextAround(content, "NOPE", 5); got != "NOPE" {
		t.Fatalf("missing match should return match, got %q", got)
	}
}
