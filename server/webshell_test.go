package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/baize/db"
)

// webshellTestServer 建一个带 PG 的 server（无 PG skip）。返回 server 与 taskID。
func webshellTestServer(t *testing.T) (*Server, *db.Task) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM webshell_assets`)
		m.Close()
	})
	task, err := m.pg.CreateTask("webshell server test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(task.ID) })
	return &Server{m: m}, task
}

// TestWebShellRegisterAndListHandler 端到端：回连登记 → 台账列出 → 更新 → 删除。
func TestWebShellRegisterAndListHandler(t *testing.T) {
	s, task := webshellTestServer(t)

	// 回连登记
	body, _ := json.Marshal(map[string]any{
		"url": "https://t.example.com/shell.php", "task_id": task.ID,
		"shell_type": "php", "path": "/var/www/shell.php", "payload": "whoami",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/ws/register", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	s.wsRegisterHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("register status=%d body=%s", rec.Code, rec.Body.String())
	}
	var ws db.WebShellAsset
	if err := json.Unmarshal(rec.Body.Bytes(), &ws); err != nil {
		t.Fatal(err)
	}
	if ws.Hits != 1 || ws.Status != "active" {
		t.Fatalf("首次登记异常: %+v", ws)
	}

	// 台账列出
	req2 := httptest.NewRequest(http.MethodGet, "/api/webshells?task_id="+i64s(task.ID), nil)
	rec2 := httptest.NewRecorder()
	s.webshellsHandler(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("list status=%d", rec2.Code)
	}
	var list webshellListResp
	if err := json.Unmarshal(rec2.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 1 || list.Items[0].URL != "https://t.example.com/shell.php" {
		t.Fatalf("list 异常: %+v", list)
	}

	// 更新状态 → killed
	body2, _ := json.Marshal(map[string]string{"status": "killed", "notes": "已清除"})
	req3 := httptest.NewRequest(http.MethodPatch, "/api/webshells/"+i64s(ws.ID), bytes.NewReader(body2))
	req3.SetPathValue("id", i64s(ws.ID))
	rec3 := httptest.NewRecorder()
	s.webshellUpdateHandler(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s", rec3.Code, rec3.Body.String())
	}
	var upd db.WebShellAsset
	_ = json.Unmarshal(rec3.Body.Bytes(), &upd)
	if upd.Status != "killed" || upd.Notes != "已清除" {
		t.Fatalf("更新异常: %+v", upd)
	}

	// 删除
	req4 := httptest.NewRequest(http.MethodDelete, "/api/webshells/"+i64s(ws.ID), nil)
	req4.SetPathValue("id", i64s(ws.ID))
	rec4 := httptest.NewRecorder()
	s.webshellDeleteHandler(rec4, req4)
	if rec4.Code != http.StatusOK {
		t.Fatalf("delete status=%d", rec4.Code)
	}
	if _, err := s.m.pg.GetWebShell(t.Context(), ws.ID); err == nil {
		t.Fatal("删除后仍可读")
	}
}

// TestWebShellRegisterRequiresURL 缺 url 应 400。
func TestWebShellRegisterRequiresURL(t *testing.T) {
	s, _ := webshellTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/ws/register", bytes.NewReader([]byte(`{"payload":"x"}`)))
	rec := httptest.NewRecorder()
	s.wsRegisterHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("缺 url status=%d 应 400", rec.Code)
	}
}
