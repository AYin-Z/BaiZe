package db

import (
	"context"
	"testing"
	"time"
)

// vulnIntelTestDB 打开测试 PG + 建临时 task，清空情报表。
func vulnIntelTestDB(t *testing.T) (*DB, *Task) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })
	if _, err := d.Exec(`DELETE FROM vuln_intel_task_links`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM vuln_intel`); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("vuln intel test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return d, task
}

// TestVulnIntelUpsert 按 cve_id upsert：新录入、重复更新、source/severity 刷新。
func TestVulnIntelUpsert(t *testing.T) {
	d, _ := vulnIntelTestDB(t)
	ctx := context.Background()
	pub := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	v, err := d.UpsertVulnIntel(ctx, VulnIntel{
		CVEID: "CVE-2026-1234", Source: "nvd", Title: "RCE", Severity: "critical",
		CVSS: 9.8, Description: "remote code exec", Published: &pub,
	})
	if err != nil {
		t.Fatal(err)
	}
	if v.Severity != "critical" || v.CVSS != 9.8 {
		t.Fatalf("首次录入异常: %+v", v)
	}

	// 重复 upsert：severity 降级 + cvss 0 不覆盖
	v2, err := d.UpsertVulnIntel(ctx, VulnIntel{
		CVEID: "CVE-2026-1234", Source: "nvd", Title: "RCE (updated)",
		Severity: "high", CVSS: 0, // 0 = 不覆盖
	})
	if err != nil {
		t.Fatal(err)
	}
	if v2.Severity != "high" || v2.CVSS != 9.8 {
		t.Fatalf("重复 upsert 异常（severity 应更新、cvss 0 不覆盖）: %+v", v2)
	}
	if v2.Title != "RCE (updated)" {
		t.Fatalf("title 未更新: %q", v2.Title)
	}
	if v2.ID != v.ID {
		t.Fatalf("同一 CVE 应复用同一行: %d vs %d", v.ID, v2.ID)
	}
}

// TestVulnIntelTimeFlowAndTaskLink 时间流排序（published DESC）+ 任务关联多对多。
func TestVulnIntelTimeFlowAndTaskLink(t *testing.T) {
	d, task := vulnIntelTestDB(t)
	ctx := context.Background()
	old := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)

	a, _ := d.UpsertVulnIntel(ctx, VulnIntel{CVEID: "CVE-2026-0001", Source: "kev", Title: "old", Severity: "high", Published: &old})
	b, _ := d.UpsertVulnIntel(ctx, VulnIntel{CVEID: "CVE-2026-0002", Source: "ghsa", Title: "new", Severity: "critical", Published: &newer})
	c, _ := d.UpsertVulnIntel(ctx, VulnIntel{CVEID: "CVE-2026-0003", Source: "poc", Title: "poc", Severity: "medium"}) // 无 published → 用 first_seen

	// 时间流：published DESC（无 published 用 first_seen=now，最新）。0003 最前（first_seen=now），
	// 其次 0002（published 2026-09），最后 0001（published 2026-01）。
	flow, err := d.ListVulnIntel(ctx, "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(flow) != 3 || flow[0].CVEID != "CVE-2026-0003" || flow[1].CVEID != "CVE-2026-0002" {
		t.Fatalf("时间流排序异常（应 0003→0002→0001）: %+v", flow)
	}

	// source 过滤
	ghsa, err := d.ListVulnIntel(ctx, "ghsa", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(ghsa) != 1 || ghsa[0].CVEID != "CVE-2026-0002" {
		t.Fatalf("ghsa 过滤异常: %+v", ghsa)
	}

	// 任务关联（多对多：a、b 关联 task）
	if err := d.LinkVulnIntelToTask(ctx, a.ID, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.LinkVulnIntelToTask(ctx, b.ID, task.ID); err != nil {
		t.Fatal(err)
	}
	linked, err := d.TaskVulnIntel(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(linked) != 2 {
		t.Fatalf("任务关联情报数=%d 应为 2", len(linked))
	}

	// 解除关联
	if err := d.UnlinkVulnIntelFromTask(ctx, a.ID, task.ID); err != nil {
		t.Fatal(err)
	}
	linked2, _ := d.TaskVulnIntel(ctx, task.ID)
	if len(linked2) != 1 || linked2[0].CVEID != "CVE-2026-0002" {
		t.Fatalf("解除关联后异常: %+v", linked2)
	}
	_ = c
}
