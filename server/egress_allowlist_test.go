package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/baize/internal/egress"
)

// TestWireEgressAllowlist 验证 settings → webfetch 校验器的接线语义（无 DB 依赖，
// 只测纯逻辑层：ParseList + Allowed 组合出的拒绝/放行判定）。
func TestWireEgressAllowlist(t *testing.T) {
	// 关闭（空/未设置）→ 不限制
	if egress.Allowed("evil.com", egress.ParseList("")) != true {
		t.Fatal("空白名单应放行（未启用）")
	}
	if egress.Allowed("evil.com", egress.ParseList("   \n ")) != true {
		t.Fatal("全空白应放行（未启用）")
	}

	// 启用 → 白名单内放行、外拒绝
	patterns := egress.ParseList("*.corp.example, targets.internal")
	if !egress.Allowed("api.corp.example", patterns) {
		t.Fatal("子域应放行")
	}
	if !egress.Allowed("corp.example", patterns) {
		t.Fatal("apex 应放行")
	}
	if !egress.Allowed("targets.internal", patterns) {
		t.Fatal("精确域应放行")
	}
	if egress.Allowed("evil.com", patterns) {
		t.Fatal("白名单外应拒绝")
	}
	if egress.Allowed("example.com.attacker.net", patterns) {
		t.Fatal("嵌套攻击域不应命中 *.corp.example")
	}

	// 清空（"")→ 关闭
	if egress.Allowed("evil.com", egress.ParseList("")) != true {
		t.Fatal("清空后应放行")
	}
}

// TestEgressAllowlistSettingRoundTrip 验证 setting 字符串的 trim/分隔语义。
func TestEgressAllowlistSettingRoundTrip(t *testing.T) {
	raw := " *.corp.example , targets.internal ; cdn.edge.com "
	patterns := egress.ParseList(raw)
	if len(patterns) != 3 {
		t.Fatalf("应解析 3 条，got %v", patterns)
	}
	if !egress.Allowed("cdn.edge.com", patterns) {
		t.Fatal("分号分隔应生效")
	}
	// trim 后写入再读回（模拟 putSettings 的 strings.TrimSpace）
	stored := strings.TrimSpace(raw)
	if egress.Allowed("evil.com", egress.ParseList(stored)) {
		t.Fatal("trim 后白名单外仍应拒绝")
	}
}
