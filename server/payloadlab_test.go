package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPayloadLabTemplates(t *testing.T) {
	s := &Server{}
	r := httptest.NewRequest(http.MethodGet, "/api/payload-lab/templates", nil)
	w := httptest.NewRecorder()
	s.payloadLabTemplatesHandler(w, r)
	if w.Code != 200 {
		t.Fatalf("期望 200，got %d", w.Code)
	}
	var out struct {
		Templates []struct {
			ID string `json:"id"`
		} `json:"templates"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Templates) != 3 {
		t.Fatalf("应返回 3 个内置模板，got %d", len(out.Templates))
	}
}

func TestPayloadLabRenderValidation(t *testing.T) {
	s := &Server{} // 无 DB：错误请求应在碰存储前 400
	cases := []struct {
		name string
		body string
	}{
		{"unknown template", `{"template_id":"evil-template","params":{}}`},
		{"missing required", `{"template_id":"hb-basic","params":{}}`},
		{"injected param", `{"template_id":"hb-basic","params":{"task_id":"t1","interval":"30;curl evil"}}`},
		{"unknown field", `{"template_id":"hb-basic","params":{"task_id":"t1","rm_rf":"true"}}`},
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodPost, "/api/payload-lab/render", bytes.NewBufferString(c.body))
		w := httptest.NewRecorder()
		s.payloadLabRenderHandler(w, r)
		if w.Code != http.StatusBadRequest {
			t.Errorf("[%s] 期望 400，got %d body=%s", c.name, w.Code, w.Body.String())
		}
	}
}

func TestPayloadLabRenderNoExecutableOutput(t *testing.T) {
	s := &Server{} // 无 DB：合法渲染仍应回文本（台账留空）
	body := `{"template_id":"hb-basic","params":{"task_id":"task-9","interval":"60"},"operator":"tester"}`
	r := httptest.NewRequest(http.MethodPost, "/api/payload-lab/render", bytes.NewBufferString(body))
	w := httptest.NewRecorder()
	s.payloadLabRenderHandler(w, r)
	if w.Code != 200 {
		t.Fatalf("期望 200，got %d body=%s", w.Code, w.Body.String())
	}
	var out payloadLabRenderResp
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Rendered == nil || out.Session == nil {
		t.Fatalf("应含 rendered + session，got %+v", out)
	}
	if out.Session.TextDigest == "" || len(out.Session.TextDigest) != 64 {
		t.Fatalf("台账应存 sha256 摘要，got %q", out.Session.TextDigest)
	}
	low := strings.ToLower(out.Rendered.Text)
	for _, bad := range []string{"curl ", "wget ", "powershell", "/bin/sh", "exec("} {
		if strings.Contains(low, bad) {
			t.Errorf("渲染文本不应含可执行片段 %q，got %q", bad, out.Rendered.Text)
		}
	}
}
