package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/Autumn-27/baize/db"
)

// mustParseTaskID 把 Manager 任务 id（string）转 int64（测试辅助）。
func mustParseTaskID(t *testing.T, id string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		t.Fatalf("task id %q 非数字: %v", id, err)
	}
	return n
}

// vulnIntelTestServer 建带 PG 的 server + 临时 task（无 PG skip）。
func vulnIntelTestServer(t *testing.T) (*Server, int64) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM vuln_intel_task_links`)
		_, _ = m.pg.Exec(`DELETE FROM vuln_intel`)
		m.Close()
	})
	// 每测试从干净态开始：清空情报（防上次运行残留 + 跨用例污染）。
	if _, err := m.pg.Exec(`DELETE FROM vuln_intel_task_links`); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`DELETE FROM vuln_intel`); err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTaskWithOptions("vuln intel server test", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustParseTaskID(t, task.ID)
	t.Cleanup(func() { _ = m.pg.DeleteTask(taskID) })
	return &Server{m: m}, taskID
}

// TestVulnIntelHandlerEndToEnd 端到端：录入 → 列表 → 按 CVE 查 → 任务关联 → 任务情报。
func TestVulnIntelHandlerEndToEnd(t *testing.T) {
	s, taskID := vulnIntelTestServer(t)

	// 录入（直接走 db，模拟 feed 拉取写入）
	intel, err := s.m.pg.UpsertVulnIntel(t.Context(), db.VulnIntel{
		CVEID: "CVE-2026-7777", Source: "kev", Title: "Known Exploited", Severity: "critical",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 列表
	req := httptest.NewRequest(http.MethodGet, "/api/vuln-intel?source=kev", nil)
	rec := httptest.NewRecorder()
	s.vulnIntelHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("list status=%d", rec.Code)
	}
	var list vulnIntelListResp
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 1 || list.Items[0].CVEID != "CVE-2026-7777" {
		t.Fatalf("list 异常: %+v", list)
	}

	// 按 CVE 查
	req2 := httptest.NewRequest(http.MethodGet, "/api/vuln-intel/CVE-2026-7777", nil)
	req2.SetPathValue("cve", "CVE-2026-7777")
	rec2 := httptest.NewRecorder()
	s.vulnIntelByCVEHandler(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("byCVE status=%d", rec2.Code)
	}

	// 任务关联
	body, _ := json.Marshal(map[string]int64{"task_id": taskID})
	req3 := httptest.NewRequest(http.MethodPost, "/api/vuln-intel/"+i64s(intel.ID)+"/link", bytes.NewReader(body))
	req3.SetPathValue("id", i64s(intel.ID))
	rec3 := httptest.NewRecorder()
	s.vulnIntelLinkHandler(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("link status=%d body=%s", rec3.Code, rec3.Body.String())
	}

	// 任务情报
	req4 := httptest.NewRequest(http.MethodGet, "/api/tasks/"+i64s(taskID)+"/vuln-intel", nil)
	req4.SetPathValue("id", i64s(taskID))
	rec4 := httptest.NewRecorder()
	s.taskVulnIntelHandler(rec4, req4)
	if rec4.Code != http.StatusOK {
		t.Fatalf("taskIntel status=%d", rec4.Code)
	}
	var taskIntel vulnIntelListResp
	if err := json.Unmarshal(rec4.Body.Bytes(), &taskIntel); err != nil {
		t.Fatal(err)
	}
	if taskIntel.Total != 1 {
		t.Fatalf("任务情报数=%d 应为 1", taskIntel.Total)
	}
}

// TestVulnIntelLinkMissingTask 关联到不存在任务应 400。
func TestVulnIntelLinkMissingTask(t *testing.T) {
	s, _ := vulnIntelTestServer(t)
	intel, err := s.m.pg.UpsertVulnIntel(t.Context(), db.VulnIntel{
		CVEID: "CVE-2026-8888", Source: "nvd", Title: "X", Severity: "high",
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]int64{"task_id": 99999999})
	req := httptest.NewRequest(http.MethodPost, "/api/vuln-intel/"+i64s(intel.ID)+"/link", bytes.NewReader(body))
	req.SetPathValue("id", i64s(intel.ID))
	rec := httptest.NewRecorder()
	s.vulnIntelLinkHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("link 到不存在任务 status=%d 应 400", rec.Code)
	}
}

// TestVulnIntelSyncParamValidation 无需 DB：非法参数应在碰存储前就 400。
func TestVulnIntelSyncParamValidation(t *testing.T) {
	s := &Server{} // 无 Manager：走到存储检查会 503，参数错误应抢先 400
	cases := []struct {
		name string
		body string
	}{
		{"bad source", `{"source":"evil"}`},
		{"bad days", `{"source":"nvd","days":365}`},
		{"bad json", `{`},
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodPost, "/api/vuln-intel/sync", bytes.NewBufferString(c.body))
		w := httptest.NewRecorder()
		s.vulnIntelSyncHandler(w, r)
		if w.Code != http.StatusBadRequest {
			t.Errorf("[%s] 期望 400，got %d body=%s", c.name, w.Code, w.Body.String())
		}
	}
}
