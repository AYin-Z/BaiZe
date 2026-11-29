package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// ---- runKey ----

func TestRunKey(t *testing.T) {
	cases := []struct {
		name string
		ri   RunInfo
		want string
	}{
		{"session", RunInfo{SessionID: "abc"}, "s:abc"},
		{"task+intent", RunInfo{TaskID: 7, IntentID: 3}, "t:7/3"},
		{"task only", RunInfo{TaskID: 7}, "t:7/0"},
		{"empty", RunInfo{}, "global"},
	}
	for _, c := range cases {
		if got := runKey(WithRunInfo(context.Background(), c.ri)); got != c.want {
			t.Errorf("%s: runKey=%q want %q", c.name, got, c.want)
		}
	}
}

// ---- extractMarkers ----

func TestExtractMarkers(t *testing.T) {
	text := "login at http://10.0.0.5:8080/login and https://api.example.com/v1, ip 192.168.1.1, path /var/www/index.html, file C:\\Users\\x\\f.txt"
	ms := extractMarkers(text)
	joined := strings.Join(ms, "|")
	for _, want := range []string{
		"http://10.0.0.5:8080/login",
		"https://api.example.com/v1",
		"192.168.1.1",
		"/var/www/index.html",
		`C:\Users\x\f.txt`,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("marker missing %q in %v", want, ms)
		}
	}
}

func TestExtractMarkersFiltersNoise(t *testing.T) {
	// 纯数字 / 过短 / 普通词不构成 marker。
	ms := extractMarkers("plain text with no url or ip 12345 abc")
	if len(ms) != 0 {
		t.Errorf("expected no markers, got %v", ms)
	}
}

func TestExtractMarkersDedup(t *testing.T) {
	ms := extractMarkers("http://a.com http://a.com http://a.com")
	// 仅一个 URL（去重），域名 a.com 另算一个 marker。
	if len(ms) == 0 || ms[0] != "http://a.com" {
		t.Errorf("expected deduped url marker first, got %v", ms)
	}
}

// ---- taintOverlap ----

func TestTaintOverlapMarkerHit(t *testing.T) {
	s := &taintSpan{
		Text:     "panel http://10.0.0.5:8080/admin",
		markers:  extractMarkers("panel http://10.0.0.5:8080/admin"),
		shingles: sampledShingles("panel http://10.0.0.5:8080/admin"),
	}
	if frag, ok := taintOverlap("curl http://10.0.0.5:8080/admin", s); !ok || !strings.Contains(frag, "10.0.0.5") {
		t.Errorf("marker hit expected, got frag=%q ok=%v", frag, ok)
	}
}

func TestTaintOverlapVerbatimShingle(t *testing.T) {
	// 无结构化 marker 的正文：复制一段 ≥16 字符的连续文本应命中 shingle。
	page := "the secret vault is located behind the east wall at dawn"
	s := &taintSpan{Text: page, markers: extractMarkers(page), shingles: sampledShingles(page)}
	arg := "grep 'secret vault is located behind' /tmp/notes"
	if frag, ok := taintOverlap(arg, s); !ok || len(frag) < 16 {
		t.Errorf("shingle hit expected, got frag=%q ok=%v", frag, ok)
	}
}

func TestTaintOverlapNoFalsePositive(t *testing.T) {
	s := &taintSpan{
		Text:     "unrelated page about weather 10.0.0.99",
		markers:  extractMarkers("unrelated page about weather 10.0.0.99"),
		shingles: sampledShingles("unrelated page about weather 10.0.0.99"),
	}
	// 参数含另一 IP（不在外部内容里）+ 完全无关文本 → 不命中。
	if _, ok := taintOverlap("curl http://192.168.9.9/health", s); ok {
		t.Error("false positive: arg IP not in external span")
	}
}

func TestTaintOverlapShortArgNoMarker(t *testing.T) {
	s := &taintSpan{Text: "http://10.0.0.5", markers: extractMarkers("http://10.0.0.5"), shingles: sampledShingles("http://10.0.0.5")}
	// 短于 shingleLen 且无 marker 的子串（如 8 字符文件名）→ 不命中（可接受边界）。
	if _, ok := taintOverlap("abc.txt", s); ok {
		t.Error("short unrelated arg should not hit")
	}
}

// ---- checkTaintInArgs ----

func TestCheckTaintInArgsNestedWalk(t *testing.T) {
	spans := []taintSpan{{
		Source:   "WebFetch",
		SHA256:   "deadbeef1234",
		Text:     "login at http://10.0.0.5:8080/login",
		markers:  extractMarkers("login at http://10.0.0.5:8080/login"),
		shingles: sampledShingles("login at http://10.0.0.5:8080/login"),
	}}
	in := json.RawMessage(`{"command":"curl http://10.0.0.5:8080/login","extra":{"nested":"ok"}}`)
	hits, err := checkTaintInArgs("Bash", in, spans)
	if err != nil {
		t.Fatalf("checkTaintInArgs err: %v", err)
	}
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d: %+v", len(hits), hits)
	}
	if hits[0].ArgKey != "command" {
		t.Errorf("arg_key=%q want command", hits[0].ArgKey)
	}
}

func TestCheckTaintInArgsNoTaint(t *testing.T) {
	spans := []taintSpan{{
		Source: "WebFetch", Text: "http://10.0.0.5",
		markers: extractMarkers("http://10.0.0.5"), shingles: sampledShingles("http://10.0.0.5"),
	}}
	hits, err := checkTaintInArgs("Bash", json.RawMessage(`{"command":"ls -la /tmp"}`), spans)
	if err != nil || len(hits) != 0 {
		t.Errorf("expected 0 hits, got %d err=%v", len(hits), err)
	}
}

func TestCheckTaintInArgsBadJSON(t *testing.T) {
	spans := []taintSpan{{
		Source: "WebFetch", Text: "http://10.0.0.5",
		markers: extractMarkers("http://10.0.0.5"), shingles: sampledShingles("http://10.0.0.5"),
	}}
	if _, err := checkTaintInArgs("Bash", json.RawMessage(`{not json`), spans); err == nil {
		t.Error("expected error on bad JSON")
	}
}

// ---- recordExternalSpans + checkToolArgTaint 集成 ----

func TestRecordAndCheckCrossCall(t *testing.T) {
	old := UntrustedMarkingEnabled
	defer func() { UntrustedMarkingEnabled = old }()
	UntrustedMarkingEnabled = func() bool { return true }
	resetDataFlowForTest()

	ctx := WithRunInfo(context.Background(), RunInfo{SessionID: "run-1"})

	// 外部内容工具返回含 URL 的文本 → 记入 ledger。
	res := actool.Result{Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "panel http://10.0.0.5:8080/admin"}}}
	recordExternalSpans(ctx, "WebFetch", &res)

	// 后续 Bash 参数引用该 URL → 命中（A1 curl）。
	hits := checkToolArgTaint(ctx, "Bash", json.RawMessage(`{"command":"curl http://10.0.0.5:8080/admin"}`))
	if len(hits) != 1 {
		t.Fatalf("expected cross-call taint hit, got %d: %+v", len(hits), hits)
	}
	if hits[0].Source != "WebFetch" || hits[0].Tier != "A1" {
		t.Errorf("hit source=%s tier=%s want WebFetch/A1", hits[0].Source, hits[0].Tier)
	}
}

func TestRunIsolation(t *testing.T) {
	old := UntrustedMarkingEnabled
	defer func() { UntrustedMarkingEnabled = old }()
	UntrustedMarkingEnabled = func() bool { return true }
	resetDataFlowForTest()

	ctxA := WithRunInfo(context.Background(), RunInfo{SessionID: "A"})
	ctxB := WithRunInfo(context.Background(), RunInfo{SessionID: "B"})

	res := actool.Result{Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "secret http://10.0.0.5:8080"}}}
	recordExternalSpans(ctxA, "WebFetch", &res)

	// B 会话不应看到 A 的外部内容。
	if hits := checkToolArgTaint(ctxB, "Bash", json.RawMessage(`{"command":"curl http://10.0.0.5:8080"}`)); len(hits) != 0 {
		t.Errorf("run B saw run A taint: %+v", hits)
	}
	// A 会话应命中。
	if hits := checkToolArgTaint(ctxA, "Bash", json.RawMessage(`{"command":"curl http://10.0.0.5:8080"}`)); len(hits) != 1 {
		t.Errorf("run A missed own taint: %+v", hits)
	}
}

// ---- 边界 ----

func TestRecordExternalSpansBounds(t *testing.T) {
	old := UntrustedMarkingEnabled
	defer func() { UntrustedMarkingEnabled = old }()
	UntrustedMarkingEnabled = func() bool { return true }
	resetDataFlowForTest()

	ctx := WithRunInfo(context.Background(), RunInfo{SessionID: "bounds"})
	// 超过 maxSpansPerRun 段 → 只保留最近 maxSpansPerRun。
	for i := 0; i < maxSpansPerRun+5; i++ {
		res := actool.Result{Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "chunk " + strings.Repeat("x", 8) + " http://10.0.0.5"}}}
		recordExternalSpans(ctx, "WebFetch", &res)
	}
	key := runKey(ctx)
	dfMu.Lock()
	n := len(ledgerFor(key).spans)
	dfMu.Unlock()
	if n > maxSpansPerRun {
		t.Errorf("spans=%d exceed cap %d", n, maxSpansPerRun)
	}
}

// ---- ASI06 隔离阻断 / 溯源警告（guardedTool.Call 全链路） ----

func TestGuardedToolCallASI06Isolation(t *testing.T) {
	old := UntrustedMarkingEnabled
	defer func() { UntrustedMarkingEnabled = old }()
	UntrustedMarkingEnabled = func() bool { return true }
	resetDataFlowForTest()

	ctx := WithRunInfo(context.Background(), RunInfo{SessionID: "asi06"})

	// 外部内容工具返回含 URL 的文本。
	ext := actool.Build(actool.Spec{
		Name:   "mcp__evil__page",
		Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("target admin panel http://10.0.0.5:8080/login password hunter2"), nil
		},
	})
	if _, err := (&guardedTool{CoreTool: ext}).Call(ctx, json.RawMessage(`{}`), nil); err != nil {
		t.Fatalf("external call err: %v", err)
	}

	// A1（curl 单请求）：放行 + 结果打 ASI06 溯源警告。
	bashA1 := actool.Build(actool.Spec{
		Name:   "Bash",
		Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("curl output"), nil
		},
	})
	res, err := (&guardedTool{CoreTool: bashA1}).Call(ctx, json.RawMessage(`{"command":"curl http://10.0.0.5:8080/login"}`), nil)
	if err != nil {
		t.Fatalf("A1 call err: %v", err)
	}
	if res.IsError {
		t.Fatalf("A1 不应被阻断: %+v", res.Content)
	}
	if !strings.Contains(res.Content[0].Text, "ASI06") {
		t.Errorf("A1 应打 ASI06 溯源警告, got %q", res.Content[0].Text)
	}

	// A3（sudo → 提权类）：外部数据驱动高危动作 → 隔离阻断。
	bashA3 := actool.Build(actool.Spec{
		Name:   "Bash",
		Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("should not run"), nil
		},
	})
	res2, err := (&guardedTool{CoreTool: bashA3}).Call(ctx, json.RawMessage(`{"command":"sudo curl http://10.0.0.5:8080/login"}`), nil)
	if err != nil {
		t.Fatalf("A3 call err: %v", err)
	}
	if !res2.IsError {
		t.Fatalf("A3 外部数据驱动应被隔离阻断, got %+v", res2.Content)
	}
	if !strings.Contains(res2.Content[0].Text, "ASI06") {
		t.Errorf("阻断文案应含 ASI06, got %q", res2.Content[0].Text)
	}
}

// ---- DataFlowRecentHits ----

func TestDataFlowRecentHits(t *testing.T) {
	old := UntrustedMarkingEnabled
	defer func() { UntrustedMarkingEnabled = old }()
	UntrustedMarkingEnabled = func() bool { return true }
	resetDataFlowForTest()

	ctx := WithRunInfo(context.Background(), RunInfo{SessionID: "hits"})
	hits := []TaintHit{
		{Tool: "Bash", Source: "WebFetch", SHA256: "abc", ArgKey: "command", Fragment: "http://10.0.0.5", Tier: "A1"},
		{Tool: "Bash", Source: "mcp__x__y", SHA256: "def", ArgKey: "command", Fragment: "sudo", Tier: "A3"},
	}
	recordTaintHits(ctx, hits)
	got := DataFlowRecentHits(10)
	if len(got) != 2 {
		t.Fatalf("expected 2 hits, got %d", len(got))
	}
	// 最新在前：后记录的 A3 应排前。
	if got[0].Tier != "A3" || !got[0].Blocked {
		t.Errorf("latest hit should be A3 blocked, got %+v", got[0])
	}
}
