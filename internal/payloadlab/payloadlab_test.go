package payloadlab

import (
	"strings"
	"testing"
	"time"
)

func TestListAndGet(t *testing.T) {
	list := List()
	if len(list) != 3 {
		t.Fatalf("应有 3 个内置模板，got %d", len(list))
	}
	for i := 1; i < len(list); i++ {
		if list[i-1].ID > list[i].ID {
			t.Fatalf("List 应按 ID 排序，got %v", list)
		}
		if _, ok := Get(list[i].ID); !ok {
			t.Errorf("Get(%q) 失败", list[i].ID)
		}
	}
}

func TestRenderHeartbeat(t *testing.T) {
	got, err := Render("hb-basic", map[string]string{
		"task_id": "task-42", "interval": "60", "summary_fields": "status,code",
	}, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if got.Kind != KindHeartbeat || got.TemplateID != "hb-basic" {
		t.Fatalf("渲染结果错误: %+v", got)
	}
	if !strings.Contains(got.Text, "task_id: task-42") || !strings.Contains(got.Text, "不含可执行载荷") {
		t.Fatalf("文本应含参数与边界声明，got %q", got.Text)
	}
	if strings.Contains(strings.ToLower(got.Text), "curl ") || strings.Contains(strings.ToLower(got.Text), "powershell") {
		t.Fatalf("渲染文本不应含可执行命令，got %q", got.Text)
	}
}

func TestValidateRejectsUnknownAndInjection(t *testing.T) {
	tpl, _ := Get("hb-basic")
	cases := []struct {
		name   string
		params map[string]string
	}{
		{"unknown field", map[string]string{"task_id": "t1", "evil_cmd": "rm -rf /"}},
		{"bad interval", map[string]string{"task_id": "t1", "interval": "1;curl evil"}},
		{"long task id", map[string]string{"task_id": strings.Repeat("a", 100)}},
		{"missing required", map[string]string{"interval": "30"}},
	}
	for _, c := range cases {
		if _, err := Validate(tpl, c.params); err == nil {
			t.Errorf("[%s] 应拒绝，got nil error", c.name)
		}
	}
}

func TestRenderProbeURLValidation(t *testing.T) {
	good := map[string]string{"task_id": "t1", "fields": "status,headers", "target_url": "https://example.com/path"}
	if _, err := Render("probe-readonly", good, time.Now()); err != nil {
		t.Fatalf("合法 http(s) URL 应通过: %v", err)
	}
	bad := map[string]string{"task_id": "t1", "fields": "status", "target_url": "file:///etc/passwd"}
	if _, err := Render("probe-readonly", bad, time.Now()); err == nil {
		t.Fatal("file:// 协议应被拒（防伪协议夹带）")
	}
}

func TestRenderUnknownTemplate(t *testing.T) {
	// 拒绝外部注入模板正文的企图（只认内置 ID）。
	if _, err := Render("custom-evil-template", map[string]string{}, time.Now()); err == nil {
		t.Fatal("未知模板应被拒")
	}
}
