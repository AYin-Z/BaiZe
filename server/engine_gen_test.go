package server

import "testing"

// TestEngineGenerationAdvancesOnPause verifies P0: Pause advances the task's
// execution generation, so a worker snapshot taken before the pause becomes
// stale and its next side-effect submission is rejected by the guard gate.
func TestEngineGenerationAdvancesOnPause(t *testing.T) {
	e := &Engine{}

	// 未暂停的任务：代次 0，worker 领取时快照也是 0 → 相等，放行。
	if got := e.generation("t1"); got != 0 {
		t.Fatalf("fresh task generation = %d, want 0", got)
	}
	snap := e.generation("t1")
	if snap != 0 {
		t.Fatalf("claim snapshot = %d, want 0", snap)
	}

	// 暂停 → 代次推进，快照过期。
	e.Pause("t1", nil)
	after := e.generation("t1")
	if after <= snap {
		t.Fatalf("after pause generation = %d, must be > snapshot %d", after, snap)
	}

	// 再次暂停 → 继续推进（每次暂停都是新一代，多次暂停都使旧快照失效）。
	e.Pause("t1", nil)
	if e.generation("t1") <= after {
		t.Fatalf("second pause generation = %d, must be > %d", e.generation("t1"), after)
	}

	// 代次按任务隔离：未动过的任务仍是 0。
	if e.generation("t2") != 0 {
		t.Fatalf("untouched task t2 generation = %d, want 0", e.generation("t2"))
	}
}

// TestEngineGenerationSnapshotRevalidation is the end-to-end generation semantic
// a worker experiences: it snapshots at claim time, and re-validates before each
// side effect. A pause between snapshot and submit must flip the verdict.
func TestEngineGenerationSnapshotRevalidation(t *testing.T) {
	e := &Engine{}

	// 领取意图：快照当前代次。
	claimGen := e.generation("job")
	validate := func() error {
		if cur := e.generation("job"); cur != claimGen {
			return errStaleGeneration(claimGen, cur)
		}
		return nil
	}

	// 提交副作用前：未暂停 → 放行。
	if err := validate(); err != nil {
		t.Fatalf("before pause validate should pass, got %v", err)
	}

	// 暂停（代次推进）→ 同一 worker 再次提交 → 拒绝。
	e.Pause("job", nil)
	if err := validate(); err == nil {
		t.Fatal("after pause validate should reject the stale worker")
	}
}

type genErr struct{ old, cur uint64 }

func (e genErr) Error() string {
	return "任务执行代次已推进"
}

func errStaleGeneration(old, cur uint64) error { return genErr{old, cur} }
