package delegation

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/baize/internal/contextpack"
)

func repeatedContext(lines int) string {
	var b strings.Builder
	for i := 0; i < lines; i++ {
		b.WriteString("证据：")
		b.WriteString(strings.Repeat("材料内容", 10))
		b.WriteString(" 编号 " + strconv.Itoa(i) + "\n")
	}
	return b.String()
}

func TestPackChildContextKeepsShortContextVerbatim(t *testing.T) {
	raw := "背景：目标仓库在 /srv/app，凭据来自 config.json。"
	got := packChildContext(&DelegateTask{Goal: "g", Context: raw, Label: "short"})
	if got != raw {
		t.Fatalf("an in-budget context must pass through untouched:\n got %q\nwant %q", got, raw)
	}
}

func TestPackChildContextPassesEmptyThrough(t *testing.T) {
	if got := packChildContext(&DelegateTask{Goal: "g", Context: "   "}); got != "   " {
		t.Fatalf("empty context must be returned as is, got %q", got)
	}
}

func TestPackChildContextDegradesOversizedContext(t *testing.T) {
	raw := repeatedContext(400)
	// Fit the index tier exactly: the summary of this material is far bigger,
	// so a pack at this budget must give up the middle.
	src := contextpack.Derive("big", raw)
	if contextpack.PackedTokens(src.Index) >= contextpack.PackedTokens(src.Summary) {
		t.Fatalf("test premise: index %d must be cheaper than summary %d",
			contextpack.PackedTokens(src.Index), contextpack.PackedTokens(src.Summary))
	}
	t.Setenv(ContextBudgetEnv, strconv.Itoa(contextpack.PackedTokens(src.Index)+8))
	got := packChildContext(&DelegateTask{Goal: "g", Context: raw, Label: "big"})
	if len(got) >= len(raw) {
		t.Fatalf("degraded context (%d) must be smaller than the raw material (%d)", len(got), len(raw))
	}
	if !strings.Contains(got, "上下文") {
		t.Fatalf("degraded context must announce its reduced fidelity:\n%s", got)
	}
	if !strings.Contains(got, "big") {
		t.Fatalf("degraded context must keep its source label:\n%s", got)
	}
}

func TestPackChildContextHonoursBudgetOverride(t *testing.T) {
	t.Setenv(ContextBudgetEnv, "120")
	if got := contextBudgetTokens(); got != 120 {
		t.Fatalf("budget = %d, want 120", got)
	}
	t.Setenv(ContextBudgetEnv, "not-a-number")
	if got := contextBudgetTokens(); got != contextpack.DefaultBudgetTokens {
		t.Fatalf("invalid budget = %d, want default %d", got, contextpack.DefaultBudgetTokens)
	}
	t.Setenv(ContextBudgetEnv, "")
	if got := contextBudgetTokens(); got != contextpack.DefaultBudgetTokens {
		t.Fatalf("empty budget = %d, want default %d", got, contextpack.DefaultBudgetTokens)
	}
}
