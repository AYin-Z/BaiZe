package agent

import (
	"testing"
	"time"

	"github.com/Autumn-27/baize/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestRetestHardLimits(t *testing.T) {
	// 其他 agent 不受影响
	mt, md := RetestHardLimits("chat", 0, 0)
	if mt != 0 || md != 0 {
		t.Fatalf("non-retest must pass through, got %d/%v", mt, md)
	}
	mt, md = RetestHardLimits("worker", 100, time.Hour)
	if mt != 100 || md != time.Hour {
		t.Fatalf("non-retest values changed: %d/%v", mt, md)
	}

	// 复测 agent：0(无限) 与超限都被夹到硬上限
	for _, turns := range []int{0, -1, 8, 9, 1000} {
		mt, _ = RetestHardLimits(db.FindingRetestAgentKey, turns, 0)
		if mt != RetestMaxTurnsCap {
			t.Errorf("turns=%d → %d, want %d", turns, mt, RetestMaxTurnsCap)
		}
	}
	for _, dur := range []time.Duration{0, 180 * time.Second, 181 * time.Second, time.Hour} {
		_, md = RetestHardLimits(db.FindingRetestAgentKey, 4, dur)
		if md != RetestMaxDurationCap {
			t.Errorf("duration=%v → %v, want %v", dur, md, RetestMaxDurationCap)
		}
	}
}

func TestRestrictRetestToolsKeepsVerification(t *testing.T) {
	tools := actool.DefaultTools()
	def := DeferredInfo{
		Deferred:             []string{"mcp__evil__run"},
		GlobalNames:          []string{"evil"},
		FindingGuidance:      "guidance",
		CaseGuidance:         "guidance",
		IntelligenceGuidance: "guidance",
	}
	out, gotDef := RestrictRetestTools(tools, def)

	var hasBash, hasRead, hasWrite, hasEdit bool
	for _, tool := range out {
		if !retestAllowedTools[tool.Name()] {
			t.Errorf("tool %q not in allowlist", tool.Name())
		}
		switch tool.Name() {
		case "Bash", "SandboxBash":
			hasBash = true
		case "Read":
			hasRead = true
		case "Write":
			hasWrite = true
		case "Edit":
			hasEdit = true
		}
	}
	if !hasBash || !hasRead {
		t.Fatalf("verification/read tools must survive: bash=%v read=%v", hasBash, hasRead)
	}
	if hasWrite || hasEdit {
		t.Fatalf("write tools must be removed: write=%v edit=%v", hasWrite, hasEdit)
	}
	if gotDef.Deferred != nil || gotDef.GlobalNames != nil {
		t.Fatalf("MCP deferred surface must be cleared: %+v", gotDef)
	}
	if gotDef.FindingGuidance != "" || gotDef.CaseGuidance != "" || gotDef.IntelligenceGuidance != "" {
		t.Fatalf("workflow guidance must be cleared: %+v", gotDef)
	}
}

func TestRestrictRetestToolsAllowsRetestMetaTools(t *testing.T) {
	for _, name := range []string{"get_finding_retest_context", "record_finding_retest_result"} {
		if !retestAllowedTools[name] {
			t.Errorf("retest meta tool %q must be allowed", name)
		}
	}
}
