package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// batchTestServer 建带 PG + Engine 的 server（无 PG skip）。
func batchTestServer(t *testing.T) *Server {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	return &Server{m: m, engine: NewEngine(m)}
}

// TestCreateTasksBatchPartialSuccess 批量建任务：部分成功语义——合法项创建，非法项进 failed 不阻断。
func TestCreateTasksBatchPartialSuccess(t *testing.T) {
	s := batchTestServer(t)
	body := `{"items":[
		{"description":"batch task A","goal":"goal A"},
		{"description":"batch task B","goal":"goal B"},
		{"description":"","goal":"","source_task_ids":["not-a-number"]}
	]}`
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/batch", bytes.NewReader([]byte(body)))
	rec := httptest.NewRecorder()
	s.createTasksBatch(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("batch status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp tasksBatchResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Created) != 2 {
		t.Fatalf("created=%d 应为 2（部分成功）: %+v", len(resp.Created), resp)
	}
	if len(resp.Failed) != 1 || resp.Failed[0].Index != 2 {
		t.Fatalf("failed=%+v 应为 1 个下标2失败", resp.Failed)
	}
	// 确认创建的两个任务确实存在
	for _, c := range resp.Created {
		if _, ok := s.m.Task(c.ID); !ok {
			t.Fatalf("任务 %s 未创建", c.ID)
		}
	}
}

// TestCreateTasksBatchEmptyAndOverLimit 空 items / 超上限拒绝。
func TestCreateTasksBatchEmptyAndOverLimit(t *testing.T) {
	s := batchTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/batch", bytes.NewReader([]byte(`{"items":[]}`)))
	rec := httptest.NewRecorder()
	s.createTasksBatch(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("空 items status=%d 应 400", rec.Code)
	}

	// 超上限：构造 maxBatchTaskCount+1 个
	var big bytes.Buffer
	big.WriteString(`{"items":[`)
	for i := 0; i <= maxBatchTaskCount; i++ {
		if i > 0 {
			big.WriteByte(',')
		}
		big.WriteString(`{"description":"t","goal":"g"}`)
	}
	big.WriteString(`]}`)
	req2 := httptest.NewRequest(http.MethodPost, "/api/tasks/batch", bytes.NewReader(big.Bytes()))
	rec2 := httptest.NewRecorder()
	s.createTasksBatch(rec2, req2)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("超限 status=%d 应 400", rec2.Code)
	}
}
