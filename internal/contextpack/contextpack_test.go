package contextpack

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

func longMaterial() string {
	var b strings.Builder
	for i := 0; i < 300; i++ {
		b.WriteString(strings.Repeat("证据行 ", 8))
		b.WriteString(strings.Repeat("料", 20))
		b.WriteString("：编号 ")
		b.WriteString(strconv.Itoa(i))
		b.WriteString("\n")
	}
	return b.String()
}

func TestDeriveBuildsThreeTiers(t *testing.T) {
	raw := longMaterial()
	src := Derive("mat-1", raw)

	if src.Raw != strings.TrimSpace(raw) {
		t.Fatal("Raw tier must be the verbatim material")
	}
	if len(src.Summary) >= len(src.Raw) {
		t.Fatalf("summary (%d) must be smaller than raw (%d)", len(src.Summary), len(src.Raw))
	}
	if len(src.Index) >= len(src.Summary) {
		t.Fatalf("index (%d) must be smaller than summary (%d)", len(src.Index), len(src.Summary))
	}
	if !strings.Contains(src.Summary, "省略") {
		t.Fatal("summary tier must mark the elided middle")
	}
	if !strings.Contains(src.Index, "共 300 行") {
		t.Fatalf("index tier must state the total line count, got:\n%s", src.Index)
	}
}

func TestDeriveKeepsShortMaterialWhole(t *testing.T) {
	src := Derive("small", "只有一行材料")
	if src.Summary != "只有一行材料" || src.Index != "1. 只有一行材料" {
		t.Fatalf("short material needs no elision: summary=%q index=%q", src.Summary, src.Index)
	}
}

func TestPlanKeepsRawWhenBudgetIsRoomy(t *testing.T) {
	src := Derive("a", "短材料")
	report, err := Plan([]Source{src}, Options{BudgetTokens: 100000})
	if err != nil {
		t.Fatalf("roomy budget must fit: %v", err)
	}
	if report.Layer != LayerRaw {
		t.Fatalf("expected raw fidelity, got %s", report.Layer)
	}
	if len(report.Included) != 1 || report.Included[0].Text != "短材料" {
		t.Fatalf("unexpected pack: %+v", report)
	}
}

func TestPlanDegradesToIndexWhenBudgetIsTight(t *testing.T) {
	raw := longMaterial()
	src := Derive("a", raw)
	// A budget that fits the index but not the summary.
	indexCost := PackedTokens(src.Index)
	summaryCost := PackedTokens(src.Summary)
	if indexCost >= summaryCost {
		t.Fatalf("test premise: index %d must be cheaper than summary %d", indexCost, summaryCost)
	}
	report, err := Plan([]Source{src}, Options{BudgetTokens: indexCost})
	if err != nil {
		t.Fatalf("index must fit: %v", err)
	}
	if report.Layer != LayerIndex {
		t.Fatalf("expected index fidelity, got %s", report.Layer)
	}
	if report.Tokens > indexCost {
		t.Fatalf("pack %d tokens exceeds budget %d", report.Tokens, indexCost)
	}
}

func TestPlanRefusesWhenNothingFits(t *testing.T) {
	src := Derive("a", longMaterial())
	_, err := Plan([]Source{src}, Options{BudgetTokens: 1})
	if !errors.Is(err, ErrBudget) {
		t.Fatalf("expected ErrBudget, got %v", err)
	}
}

func TestPlanHonoursPriorityOrder(t *testing.T) {
	big := Derive("big", longMaterial())
	big.Priority = 1
	small := Source{ID: "small", Raw: "要紧的那一条", Summary: "要紧的那一条", Index: "1. 要紧的那一条", Priority: 10}

	report, err := Plan([]Source{big, small}, Options{BudgetTokens: PackedTokens(small.Raw) + 4})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// The high-priority source must be what survives a tiny budget.
	if len(report.Included) == 0 {
		t.Fatal("pack included nothing")
	}
	if report.Included[0].Source.ID != "small" {
		t.Fatalf("priority source packed first, got %q", report.Included[0].Source.ID)
	}
}

func TestRenderAnnouncesReducedFidelity(t *testing.T) {
	src := Derive("a", longMaterial())
	report, err := Plan([]Source{src}, Options{BudgetTokens: PackedTokens(src.Index)})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := report.Render()
	if !strings.Contains(out, "## [a · index]") {
		t.Fatalf("render must label the source and its tier, got:\n%s", out)
	}
	if report.Layer != LayerRaw && !strings.Contains(out, "上下文") {
		t.Fatalf("reduced fidelity must say so, got:\n%s", out)
	}
}

func TestPlanKeepsMixedFidelityPerSource(t *testing.T) {
	big := Derive("big", longMaterial())
	big.Priority = 1
	tiny := Source{ID: "tiny", Raw: "要紧的一条", Summary: "要紧的一条", Index: "1. 要紧的一条", Priority: 9}

	// A budget that cannot hold the big source raw but can hold it as an
	// index, plus the tiny source verbatim.
	budget := PackedTokens(big.Index) + PackedTokens(tiny.Raw) + 4
	report, err := Plan([]Source{big, tiny}, Options{BudgetTokens: budget})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(report.Included) != 2 {
		t.Fatalf("expected both sources, got %d: %+v", len(report.Included), report.Included)
	}
	byID := map[string]Packed{}
	for _, p := range report.Included {
		byID[p.Source.ID] = p
	}
	if byID["tiny"].Layer != LayerRaw {
		t.Fatalf("tiny source should stay raw, got %s", byID["tiny"].Layer)
	}
	if byID["big"].Layer != LayerIndex {
		t.Fatalf("big source should degrade to index, got %s", byID["big"].Layer)
	}
	if report.Layer != LayerIndex {
		t.Fatalf("pack floor = %s, want index", report.Layer)
	}
	if report.Tokens > budget {
		t.Fatalf("pack %d tokens exceeds budget %d", report.Tokens, budget)
	}
}

func TestPlanReportsDroppedSources(t *testing.T) {
	kept := Source{ID: "kept", Raw: "短", Summary: "短", Index: "1. 短", Priority: 10}
	gone := Source{ID: "gone", Raw: "只有全文可用", Priority: 1}
	report, err := Plan([]Source{kept, gone}, Options{BudgetTokens: PackedTokens("短") + 2})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(report.Dropped) != 1 || report.Dropped[0].Source.ID != "gone" {
		t.Fatalf("expected the over-budget source dropped, got %+v", report.Dropped)
	}
}

func TestRenderEmptyReport(t *testing.T) {
	if got := (Report{}).Render(); got != "" {
		t.Fatalf("empty report must render empty, got %q", got)
	}
}

func TestOptionsDefaultsAndClamps(t *testing.T) {
	o := normalize(Options{})
	if o.BudgetTokens != DefaultBudgetTokens {
		t.Fatalf("default budget = %d", o.BudgetTokens)
	}
	if o.StartLayer != LayerRaw || o.MinLayer != LayerIndex {
		t.Fatalf("unexpected ladder %v..%v", o.StartLayer, o.MinLayer)
	}
	// A start above the floor must clamp down, never skip tiers.
	o = normalize(Options{BudgetTokens: 10, StartLayer: LayerRaw, MinLayer: LayerIndex})
	if o.StartLayer != LayerRaw {
		t.Fatalf("start layer = %v", o.StartLayer)
	}
}
