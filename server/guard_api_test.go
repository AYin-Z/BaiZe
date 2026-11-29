package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// guardAPIReq 以 &Server{} 直接调用 handler（处理器不触碰服务状态，仅读 agent ledger）。
func guardAPIReq(t *testing.T, fn func(w http.ResponseWriter, r *http.Request), path string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	w := httptest.NewRecorder()
	fn(w, r)
	return w
}

// decodeHits 解析 {"hits":[...]}，返回 hits 数组（nil 表示解析失败）。
func decodeHits(t *testing.T, body []byte) []any {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("响应非合法 JSON: %v", err)
	}
	raw, ok := m["hits"]
	if !ok {
		t.Fatalf("响应缺少 hits 字段: %s", body)
	}
	var arr []any
	if err := json.Unmarshal(raw, &arr); err != nil {
		t.Fatalf("hits 非数组: %v", err)
	}
	return arr
}

func TestGuardAPI_DataFlowRecentEmpty(t *testing.T) {
	w := guardAPIReq(t, (&Server{}).dataFlowRecent, "/api/guard/dataflow/recent")
	if w.Code != http.StatusOK {
		t.Fatalf("期望 200, got %d: %s", w.Code, w.Body.String())
	}
	hits := decodeHits(t, w.Body.Bytes())
	if len(hits) != 0 {
		t.Fatalf("空 ledger 应返回空数组, got %d 条", len(hits))
	}
}

func TestGuardAPI_IntentDriftRecentEmpty(t *testing.T) {
	w := guardAPIReq(t, (&Server{}).intentDriftRecent, "/api/guard/intent-drift/recent")
	if w.Code != http.StatusOK {
		t.Fatalf("期望 200, got %d: %s", w.Code, w.Body.String())
	}
	hits := decodeHits(t, w.Body.Bytes())
	if len(hits) != 0 {
		t.Fatalf("空 ledger 应返回空数组, got %d 条", len(hits))
	}
}

func TestGuardAPI_DefaultLimitOK(t *testing.T) {
	// 不带 limit -> 用默认 50，200。
	w := guardAPIReq(t, (&Server{}).dataFlowRecent, "/api/guard/dataflow/recent")
	if w.Code != http.StatusOK {
		t.Fatalf("默认 limit 应 200, got %d", w.Code)
	}
}

func TestGuardAPI_LimitCapNoError(t *testing.T) {
	// limit 超上限 -> 截断而非报错。
	cases := []struct {
		path string
		fn   func(w http.ResponseWriter, r *http.Request)
	}{
		{"/api/guard/dataflow/recent?limit=9999", (&Server{}).dataFlowRecent},
		{"/api/guard/intent-drift/recent?limit=9999", (&Server{}).intentDriftRecent},
	}
	for _, c := range cases {
		w := guardAPIReq(t, c.fn, c.path)
		if w.Code != http.StatusOK {
			t.Fatalf("%s 上限截断应 200, got %d", c.path, w.Code)
		}
	}
}

func TestGuardAPI_BadLimit(t *testing.T) {
	cases := []struct {
		path string
		fn   func(w http.ResponseWriter, r *http.Request)
	}{
		{"/api/guard/dataflow/recent?limit=abc", (&Server{}).dataFlowRecent},
		{"/api/guard/dataflow/recent?limit=0", (&Server{}).dataFlowRecent},
		{"/api/guard/dataflow/recent?limit=-3", (&Server{}).dataFlowRecent},
		{"/api/guard/intent-drift/recent?limit=xyz", (&Server{}).intentDriftRecent},
	}
	for _, c := range cases {
		w := guardAPIReq(t, c.fn, c.path)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s 非法 limit 应 400, got %d: %s", c.path, w.Code, w.Body.String())
		}
	}
}
