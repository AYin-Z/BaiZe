package db

import (
	"context"
	"testing"
)

// webshellTestDB 打开测试 PG（无 PG 自动 skip），建一个临时 task 供外键关联。
func webshellTestDB(t *testing.T) (*DB, *Task) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })
	// 每测试从干净态开始：清空台账（防上次运行残留 + 跨用例污染）。
	if _, err := d.Exec(`DELETE FROM webshell_assets`); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("webshell test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM webshell_assets`)
		_ = d.DeleteTask(task.ID)
	})
	return d, task
}

// TestWebShellHeartbeatUpsert 回连心跳 upsert：新 URL 登记 hits=1，重复 URL hits+1 且 last_payload 刷新。
func TestWebShellHeartbeatUpsert(t *testing.T) {
	d, task := webshellTestDB(t)
	ctx := context.Background()

	ws, err := d.UpsertWebShellHeartbeat(ctx, "https://t.example.com/shell.php", &task.ID, "php", "/var/www/shell.php", "whoami")
	if err != nil {
		t.Fatal(err)
	}
	if ws.Hits != 1 || ws.Status != "active" || ws.ShellType != "php" {
		t.Fatalf("首次登记异常: %+v", ws)
	}
	if ws.LastPayload != "whoami" {
		t.Fatalf("last_payload=%q", ws.LastPayload)
	}

	// 重复回连：hits=2，payload 刷新
	ws2, err := d.UpsertWebShellHeartbeat(ctx, "https://t.example.com/shell.php", &task.ID, "php", "", "id")
	if err != nil {
		t.Fatal(err)
	}
	if ws2.Hits != 2 {
		t.Fatalf("重复回连 hits=%d 应为 2", ws2.Hits)
	}
	if ws2.LastPayload != "id" {
		t.Fatalf("重复回连 payload 未刷新: %q", ws2.LastPayload)
	}
	if ws2.ID != ws.ID {
		t.Fatalf("同一 URL 应复用同一行: %d vs %d", ws.ID, ws2.ID)
	}
}

// TestWebShellRegisterAndList 显式登记 + 按 task/status 过滤。
func TestWebShellRegisterAndList(t *testing.T) {
	d, task := webshellTestDB(t)
	ctx := context.Background()

	if _, err := d.RegisterWebShell(ctx, "https://a.example.com/cmd.jsp", &task.ID, "jsp", "/web/cmd.jsp", "探测发现"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RegisterWebShell(ctx, "https://b.example.com/x.py", nil, "py", "/tmp/x.py", ""); err != nil {
		t.Fatal(err)
	}
	// 把 b 标 killed，测 status 过滤
	all, err := d.ListWebShells(ctx, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("全部台账 len=%d 应为 2", len(all))
	}

	// 按 task 过滤 → 只有 a
	byTask, err := d.ListWebShells(ctx, &task.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(byTask) != 1 || byTask[0].URL != "https://a.example.com/cmd.jsp" {
		t.Fatalf("按 task 过滤异常: %+v", byTask)
	}

	// 更新 b → killed，按 status 过滤
	var bID int64
	for _, w := range all {
		if w.URL == "https://b.example.com/x.py" {
			bID = w.ID
		}
	}
	if err := d.UpdateWebShell(ctx, bID, "killed", "已清除"); err != nil {
		t.Fatal(err)
	}
	killed, err := d.ListWebShells(ctx, nil, "killed")
	if err != nil {
		t.Fatal(err)
	}
	if len(killed) != 1 || killed[0].Notes != "已清除" {
		t.Fatalf("按 status=killed 过滤异常: %+v", killed)
	}
}

// TestWebShellDelete 删除台账行。
func TestWebShellDelete(t *testing.T) {
	d, task := webshellTestDB(t)
	ctx := context.Background()

	ws, err := d.RegisterWebShell(ctx, "https://d.example.com/s.asp", &task.ID, "asp", "/web/s.asp", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteWebShell(ctx, ws.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetWebShell(ctx, ws.ID); err == nil {
		t.Fatal("删除后仍可读，应报错")
	}
}
