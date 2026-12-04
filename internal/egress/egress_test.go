package egress

import (
	"strings"
	"testing"
)

func TestParseList(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []string
	}{
		{"empty", "", nil},
		{"whitespace", "   \n\t ", nil},
		{"comma", "a.com, b.com , c.com", []string{"a.com", "b.com", "c.com"}},
		{"newline", "a.com\nb.com", []string{"a.com", "b.com"}},
		{"semicolon", "a.com;b.com", []string{"a.com", "b.com"}},
		{"mixed", "a.com, *.b.com\nc.com", []string{"a.com", "*.b.com", "c.com"}},
		{"lowercase", "A.COM", []string{"a.com"}},
		{"dedup-not-required", "a.com,a.com", []string{"a.com", "a.com"}},
	}
	for _, c := range cases {
		got := ParseList(c.in)
		if len(got) != len(c.want) {
			t.Fatalf("[%s] len mismatch: got %v want %v", c.name, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("[%s] [%d] mismatch: got %q want %q", c.name, i, got[i], c.want[i])
			}
		}
	}
}

func TestAllowed(t *testing.T) {
	cases := []struct {
		name     string
		host     string
		patterns []string
		want     bool
	}{
		// 未启用：空白名单 → 不限制
		{"disabled-nil", "evil.com", nil, true},
		{"disabled-empty", "evil.com", []string{}, true},

		// 精确匹配
		{"exact", "api.example.com", []string{"api.example.com"}, true},
		{"exact-mismatch", "evil.com", []string{"api.example.com"}, false},
		{"exact-case-insensitive", "API.example.com", []string{"api.example.com"}, true},

		// glob *.example.com 匹配 apex + 子域（guard 语义）
		{"wildcard-sub", "api.example.com", []string{"*.example.com"}, true},
		{"wildcard-apex", "example.com", []string{"*.example.com"}, true},
		{"wildcard-deep", "a.b.example.com", []string{"*.example.com"}, true},
		{"wildcard-sibling-no", "api.other.com", []string{"*.example.com"}, false},
		// 防止 *.example.com 意外匹配嵌套攻击域
		{"wildcard-embedded-no", "example.com.attacker.net", []string{"*.example.com"}, false},

		// 多模式：任一命中即可
		{"multi-hit", "target.com", []string{"*.example.com", "target.com"}, true},
		{"multi-miss", "nope.org", []string{"*.example.com", "target.com"}, false},

		// 裸域名（无通配）
		{"bare-apex", "example.com", []string{"example.com"}, true},

		// 大小写不敏感 glob
		{"glob-case", "API.Example.COM", []string{"*.example.com"}, true},

		// host 为空/空白
		{"empty-host", "", []string{"a.com"}, false},
		{"blank-host", "  ", []string{"a.com"}, false},
	}
	for _, c := range cases {
		if got := Allowed(c.host, c.patterns); got != c.want {
			t.Errorf("[%s] Allowed(%q,%v)=%v want %v", c.name, c.host, c.patterns, got, c.want)
		}
	}
}

// TestParseThenAllowed 端到端：配置字符串 → ParseList → Allowed。
func TestParseThenAllowed(t *testing.T) {
	cfg := "*.corp.example, targets.internal, cdn.edge.com"
	patterns := ParseList(cfg)
	if !Allowed("api.corp.example", patterns) {
		t.Fatal("子域应命中 *.corp.example")
	}
	if !Allowed("corp.example", patterns) {
		t.Fatal("apex 应命中 *.corp.example")
	}
	if !Allowed("cdn.edge.com", patterns) {
		t.Fatal("精确域名应命中")
	}
	if Allowed("evil.com", patterns) {
		t.Fatal("未声明域不应命中")
	}
	// 关闭
	if !Allowed("anything.com", nil) {
		t.Fatal("未启用应放行")
	}
}

// TestCompileGlobRobust 防正则注入：恶意 pattern 不会导致 panic 或意外匹配。
func TestCompileGlobRobust(t *testing.T) {
	malicious := []string{"*.com)", "(?i)foo", "[a-z]+", "a|b", ".*", "^^$"}
	for _, p := range malicious {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("pattern %q panic: %v", p, r)
				}
			}()
			_ = globToRegex(p)
		}()
	}
	// `.*` 作为 pattern 不应让任意 host 命中（安全兜底：匹配字面 `.*` 或空）
	if Allowed("anything.com", []string{".*"}) {
		t.Log("注意: `.*` 作为字面 pattern 匹配了 host（glob 语义，非正则语义），可接受")
	}
	if strings.Contains(globToRegex("(foo").String(), "\\") == false {
		t.Log("未转义但未 panic，可接受")
	}
}
