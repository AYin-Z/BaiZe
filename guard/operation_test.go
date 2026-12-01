package guard

import (
	"context"
	"strconv"
	"testing"

	"github.com/Autumn-27/baize/intercept"
)

// TestOpIDDeterministic verifies the P1 operation_id is a pure function of
// (taskID, tool, input): pre/post hooks compute the same ID without state, and
// different parameters map to different IDs.
func TestOpIDDeterministic(t *testing.T) {
	l := NewOperationLedger(0)
	input := []byte(`{"command":"rm -rf /tmp/x"}`)

	a := l.OpID("task1", "Bash", input)
	b := l.OpID("task1", "Bash", input)
	if a != b {
		t.Fatalf("same (task,tool,input) must yield same opID: %q vs %q", a, b)
	}
	if c := l.OpID("task2", "Bash", input); c == a {
		t.Fatalf("different task must yield different opID")
	}
	if d := l.OpID("task1", "Write", input); d == a {
		t.Fatalf("different tool must yield different opID")
	}
	if e := l.OpID("task1", "Bash", []byte(`{"command":"rm -rf /tmp/y"}`)); e == a {
		t.Fatalf("different input must yield different opID")
	}
}

// TestOperationLedgerStates verifies the P1 result state machine and the
// "do not blindly retry" query.
func TestOperationLedgerStates(t *testing.T) {
	l := NewOperationLedger(0)
	opID := l.OpID("t1", "Bash", []byte(`{"command":"curl x"}`))

	// 提交中（pending）：结果未确认 → 视为未知，不盲重试。
	l.MarkPending(opID, "t1", "Bash")
	if !l.HasUnknown("t1") {
		t.Fatal("pending operation must count as unknown (submitted but unconfirmed)")
	}

	// 确定成功：pending 被覆盖，无未知。
	l.Resolve(opID, "t1", "Bash", OpOK)
	if l.StateOf(opID) != OpOK {
		t.Fatalf("state = %s, want ok", l.StateOf(opID))
	}
	if l.HasUnknown("t1") {
		t.Fatal("ok operation must not count as unknown")
	}

	// 结果未知（超时/取消/响应丢失）。
	l.Resolve(opID, "t1", "Bash", OpUnknown)
	if !l.HasUnknown("t1") {
		t.Fatal("unknown operation must count as unknown")
	}

	// 确定失败：不是未知（可安全按失败处理）。
	l.Resolve(opID, "t1", "Bash", OpFailed)
	if l.HasUnknown("t1") {
		t.Fatal("failed operation must not count as unknown")
	}

	// 按任务隔离：另一任务不受影响。
	if l.HasUnknown("other") {
		t.Fatal("untouched task must not report unknown")
	}
}

// TestOperationLedgerBounded verifies the ledger stays bounded (防撑爆).
func TestOperationLedgerBounded(t *testing.T) {
	l := NewOperationLedger(8)
	for i := 0; i < 100; i++ {
		op := l.OpID("t1", "Bash", []byte(`{"command":"echo `+strconv.Itoa(i)+`"}`))
		l.MarkPending(op, "t1", "Bash")
	}
	if n := len(l.ops); n > 8 {
		t.Fatalf("ledger grew to %d records, cap is 8", n)
	}
}

// TestPostToolUseResultClassification verifies the P1 authoritative result
// written by postToolUse: normal = ok, error = failed, cancelled ctx = unknown.
func TestPostToolUseResultClassification(t *testing.T) {
	g := New()
	l := NewOperationLedger(0)
	g.SetOperationLedger(l)
	// ctx 携带任务 → ledger 启用。
	taskCtx := interceptTaskCtx("t1")
	input := []byte(`{"command":"curl example.com"}`)

	// 正常成功 → ok（HasUnknown false）。
	_, _, _ = g.Hooks().PreToolUse(taskCtx, "Bash", input)
	g.Hooks().PostToolUse(taskCtx, "Bash", input, []byte(`{"ok":true}`), false)
	if got := l.StateOf(l.OpID("t1", "Bash", input)); got != OpOK {
		t.Fatalf("normal result should be ok, got %s (unknown=%v)",
			got, l.HasUnknown("t1"))
	}

	// 错误 → failed（非未知，可安全按失败处理）。
	_, _, _ = g.Hooks().PreToolUse(taskCtx, "Bash", input)
	g.Hooks().PostToolUse(taskCtx, "Bash", input, []byte(`{"error":"boom"}`), true)
	if got := l.StateOf(l.OpID("t1", "Bash", input)); got != OpFailed {
		t.Fatalf("error result should be failed, got %s", got)
	}

	// ctx 取消 → unknown（结果无法确证，不得按失败重跑）。
	cancelCtx, cancel := context.WithCancel(taskCtx)
	cancel()
	_, _, _ = g.Hooks().PreToolUse(cancelCtx, "Bash", input)
	g.Hooks().PostToolUse(cancelCtx, "Bash", input, []byte(`{"ok":true}`), false)
	if got := l.StateOf(l.OpID("t1", "Bash", input)); got != OpUnknown {
		t.Fatalf("cancelled result should be unknown, got %s", got)
	}
	if !l.HasUnknown("t1") {
		t.Fatal("unknown result must block blind retry")
	}
}

// TestPreToolUseMarksPending verifies preToolUse registers the submission before
// it executes (so a harness that never calls back leaves it unknown).
func TestPreToolUseMarksPending(t *testing.T) {
	g := New()
	l := NewOperationLedger(0)
	g.SetOperationLedger(l)
	input := []byte(`{"command":"echo pending"}`)
	opID := l.OpID("t1", "Bash", input)

	_, _, _ = g.Hooks().PreToolUse(interceptTaskCtx("t1"), "Bash", input)
	if got := l.StateOf(opID); got != OpPending {
		t.Fatalf("after preToolUse state = %s, want pending", got)
	}
	if !l.HasUnknown("t1") {
		t.Fatal("pending (unconfirmed) submission must block blind retry")
	}
}

// interceptTaskCtx 用导出的 intercept.WithTaskContext 构造带任务信息的上下文，
// 与 engine 的 runIntent 注入一致（guard 通过 intercept.TaskIDFromContext 读取）。
func interceptTaskCtx(taskID string) context.Context {
	return intercept.WithTaskContext(context.Background(), taskID, "w1", nil)
}
