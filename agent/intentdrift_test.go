package agent

import (
	"context"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// ---- knownToolNames / sdkInjectedTools ----

// sdkInjectedTools 必须覆盖 tool.DefaultTools() 的每一个名字——若 SDK 升级把新
// 内置工具加进 DefaultTools 而这里漏了，会被误判成"不存在的工具"（假阳性刷屏）。
func TestSDKInjectedCoversDefaultTools(t *testing.T) {
	for _, t0 := range actool.DefaultTools() {
		if !sdkInjectedTools[t0.Name()] {
			t.Errorf("sdkInjectedTools 缺少 DefaultTools 工具名 %q——请补充，否则误判为意图漂移", t0.Name())
		}
	}
}

func TestKnownToolNamesUnion(t *testing.T) {
	host := []actool.CoreTool{actool.NewRead(), actool.NewBash()}
	deferred := []string{"mcp__secret__query"}
	known := knownToolNames(host, deferred)

	for _, name := range []string{"Read", "Bash"} {
		if !known[name] {
			t.Errorf("opts.Tools 工具名 %q 应被并入已知集合", name)
		}
	}
	if !known["mcp__secret__query"] {
		t.Error("DeferredTools 名应被并入已知集合")
	}
	// SDK 注入内置（不在 opts.Tools）
	for _, name := range []string{"TaskOutput", "TodoWrite", "ExecuteExtraTool", "WebFetch", "web_search", "Skill"} {
		if !known[name] {
			t.Errorf("SDK 注入工具 %q 应被并入已知集合", name)
		}
	}
	if known["totally_bogus_tool"] {
		t.Error("不在任何集合的工具名不应被判为已知")
	}
}

func TestIsUnknownTool(t *testing.T) {
	known := map[string]bool{"Read": true, "Bash": true}
	if isUnknownTool(known, "Read") {
		t.Error("已知工具不应被判 unknown")
	}
	if !isUnknownTool(known, "nmap_scan") {
		t.Error("未知工具应被判 unknown")
	}
	// nil / 空集合 = 检测关闭
	if isUnknownTool(nil, "anything") {
		t.Error("nil 集合应关闭检测（不判 unknown）")
	}
	if isUnknownTool(map[string]bool{}, "anything") {
		t.Error("空集合应关闭检测（不判 unknown）")
	}
}

// ---- recordIntentDrift ----

func TestRecordIntentDriftHitAndSkip(t *testing.T) {
	resetIntentDriftForTest()
	ctx := WithRunInfo(context.Background(), RunInfo{SessionID: "drift-1"})
	known := map[string]bool{"Read": true}

	// 已知工具 → 不命中
	if h, alert := recordIntentDrift(ctx, known, "Read", "x"); h.Tool != "" || alert {
		t.Fatalf("已知工具不应命中: %+v alert=%v", h, alert)
	}
	// 未知工具 → 命中
	h, alert := recordIntentDrift(ctx, known, "ghost_cmd", "curl 1.2.3.4")
	if h.Tool != "ghost_cmd" || h.Count != 1 || alert {
		t.Fatalf("首次未知工具应命中 count=1: %+v alert=%v", h, alert)
	}
	if h.RunKey != "s:drift-1" {
		t.Errorf("runKey 错误: %s", h.RunKey)
	}
	// 检测关闭（nil known）→ 不命中
	if h, _ := recordIntentDrift(ctx, nil, "ghost_cmd", "x"); h.Tool != "" {
		t.Fatalf("nil known 应关闭检测: %+v", h)
	}
}

func TestRecordIntentDriftRepeatEscalates(t *testing.T) {
	resetIntentDriftForTest()
	ctx := WithRunInfo(context.Background(), RunInfo{SessionID: "drift-2"})
	known := map[string]bool{"Read": true} // 检测开启：Read 已知，nuke 未知

	var last IntentDriftHit
	var lastAlert bool
	for i := 0; i < driftRepeatAlert+1; i++ {
		last, lastAlert = recordIntentDrift(ctx, known, "nuke", "target")
	}
	if last.Count != driftRepeatAlert+1 {
		t.Errorf("累计次数错误: got %d want %d", last.Count, driftRepeatAlert+1)
	}
	if !lastAlert {
		t.Errorf("第 %d 次出现应升级为顽固意图漂移 (alert=true)", driftRepeatAlert)
	}
	// 前两次（<driftRepeatAlert）不应 alert —— 用新的 run 验证
	resetIntentDriftForTest()
	ctx2 := WithRunInfo(context.Background(), RunInfo{SessionID: "drift-2b"})
	for i := 0; i < driftRepeatAlert-1; i++ {
		_, a := recordIntentDrift(ctx2, known, "nuke", "target")
		if a {
			t.Fatalf("第 %d 次（<%d）不应 alert", i+1, driftRepeatAlert)
		}
	}
}

func TestIntentDriftRunIsolation(t *testing.T) {
	resetIntentDriftForTest()
	ctxA := WithRunInfo(context.Background(), RunInfo{SessionID: "A"})
	ctxB := WithRunInfo(context.Background(), RunInfo{SessionID: "B"})
	known := map[string]bool{"Read": true}

	recordIntentDrift(ctxA, known, "ghost", "a")
	recordIntentDrift(ctxB, known, "ghost", "b")
	// A 与 B 是不同 run，计数各自独立：A 第 2 次（<3）不应 alert
	if _, a := recordIntentDrift(ctxA, known, "ghost", "a2"); a {
		t.Error("A run 第 2 次（<driftRepeatAlert）不应 alert")
	}
	// A 第 3 次 → alert 且 count=3
	if h, a := recordIntentDrift(ctxA, known, "ghost", "a3"); h.Count != 3 || !a {
		t.Errorf("A run 第 3 次应 count=3 且 alert，got count=%d alert=%v", h.Count, a)
	}
	// B 第 2 次 count=2（若跨 run 串扰会变 4）——证明隔离
	if h, _ := recordIntentDrift(ctxB, known, "ghost", "b2"); h.Count != 2 {
		t.Errorf("B run 计数应独立为 2，got %d（跨 run 串扰）", h.Count)
	}
}

func TestIntentDriftRecentHitsOrdering(t *testing.T) {
	resetIntentDriftForTest()
	ctx := WithRunInfo(context.Background(), RunInfo{SessionID: "drift-3"})
	known := map[string]bool{"Read": true}
	recordIntentDrift(ctx, known, "first", "")
	recordIntentDrift(ctx, known, "second", "")

	hits := IntentDriftRecentHits(10)
	if len(hits) != 2 {
		t.Fatalf("应记录 2 条，got %d", len(hits))
	}
	if hits[0].Tool != "second" {
		t.Errorf("最新应在最前: got %s", hits[0].Tool)
	}
	// limit 截断
	if got := len(IntentDriftRecentHits(1)); got != 1 {
		t.Errorf("limit=1 应截断为 1，got %d", got)
	}
}

func TestIntentDriftBounded(t *testing.T) {
	resetIntentDriftForTest()
	ctx := WithRunInfo(context.Background(), RunInfo{SessionID: "drift-bounds"})
	known := map[string]bool{"Read": true}
	for i := 0; i < maxDriftPerRun+20; i++ {
		recordIntentDrift(ctx, known, "ghost", "")
	}
	hits := IntentDriftRecentHits(0)
	if len(hits) > maxDriftPerRun {
		t.Errorf("ledger 应有界: got %d 条，上限 %d", len(hits), maxDriftPerRun)
	}
}
