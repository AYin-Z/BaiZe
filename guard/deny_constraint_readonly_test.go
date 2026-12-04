package guard

import (
	"encoding/json"
	"testing"
)

// 只读探测（A0/A1）在有 deny 约束的任务里不应触发人工审批——审批噪音修复的核心断言。
// 探针技巧：传已取消的 ctx，如果代码仍走 ask 分流，askWithDecision 会在 ctx.Err()!=nil
// 时直接 block；放行则返回未拦截。
func TestDenyConstraintDoesNotEscalateReadOnly(t *testing.T) {
	ic := newTestInterceptor(t)
	g := NewWithInterceptor(ic)
	g.SetDenyConstraintCheck(func() bool { return true })

	readOnly := []string{
		`{"command":"ls -la"}`,
		`{"command":"curl -s http://127.0.0.1:3000/"}`,
		`{"command":"nmap -p 80 127.0.0.1"}`,
		`{"command":"dig example.com"}`,
	}
	for _, raw := range readOnly {
		if blocked, _, _ := g.Hooks().PreToolUse(canceledCtx(), "Bash", json.RawMessage(raw)); blocked {
			t.Fatalf("read-only call must not escalate to approval: %s", raw)
		}
	}

	// 写类动作(A2)仍必须走审批：已取消 ctx 下应被 block。
	if blocked, _, _ := g.Hooks().PreToolUse(canceledCtx(), "Bash",
		json.RawMessage(`{"command":"touch /tmp/deny-probe"}`)); !blocked {
		t.Fatal("stateful call (A2) must still escalate to approval")
	}
}

// 严格模式可恢复历史行为：任何调用（含 A0）都转审批。
func TestStrictDenyEscalationRestoresBlanketApproval(t *testing.T) {
	ic := newTestInterceptor(t)
	g := NewWithInterceptor(ic)
	g.SetDenyConstraintCheck(func() bool { return true })
	g.SetStrictDenyEscalation(true)

	if blocked, _, _ := g.Hooks().PreToolUse(canceledCtx(), "Bash",
		json.RawMessage(`{"command":"ls -la"}`)); !blocked {
		t.Fatal("strict mode: even read-only calls must escalate")
	}
}
