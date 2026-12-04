package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
)

func retestDB(t *testing.T) (*DB, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	fid, err := d.AddFinding(0, 0, "retest-test", "测试漏洞", "high", "original summary", "original evidence", "worker", nil, "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, fid)
		_, _ = d.DeleteFinding(fid)
		d.Close()
	})
	return d, fid
}

// seedRetestVerification 模拟宿主记录的一次成功验证工具调用。
// P0 证据门槛只认宿主写入的 tool_result，模型自述的 evidence 不算数。
func seedRetestVerification(t *testing.T, d *DB, convID int64) {
	t.Helper()
	_, err := d.Exec(`INSERT INTO conversation_activities
(conversation_id,worker,kind,tool,tool_use_id,is_error,summary,detail,created_at)
VALUES ($1,'retester','tool_result','Bash','verify-1',false,'验证请求','HTTP 200',now() + interval '1 second')`, convID)
	if err != nil {
		t.Fatal(err)
	}
}

func TestRetestAtomicDeduplicationAndHistory(t *testing.T) {
	d, fid := retestDB(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	createdCount := 0
	ids := make([]int64, 0, 8)
	for range 8 {
		wg.Go(func() {
			r, c, created, err := d.CreateFindingRetest(t.Context(), fid, "  修复版本 v2  ")
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			ids = append(ids, r.ID)
			if created {
				createdCount++
				if c == nil {
					t.Error("created without conversation")
				}
			}
		})
	}
	wg.Wait()
	if createdCount != 1 || len(ids) != 8 {
		t.Fatalf("created=%d ids=%v", createdCount, ids)
	}
	for _, id := range ids {
		if id != ids[0] {
			t.Fatal("duplicate active retests", ids)
		}
	}
	rows, err := d.ListFindingRetests(fid)
	if err != nil || len(rows) != 1 {
		t.Fatalf("history=%v err=%v", rows, err)
	}
	r := rows[0]
	if r.Snapshot != nil {
		t.Fatal("history leaks large snapshot")
	}
	ctx := t.Context()
	full, err := d.FindingRetestForConversation(ctx, *r.ConversationID)
	if err != nil || !strings.Contains(string(full.Snapshot), "original evidence") {
		t.Fatalf("snapshot=%+v err=%v", full, err)
	}
	var messages int
	if err := d.QueryRow(`SELECT count(*) FROM conversation_activities WHERE conversation_id=$1 AND kind='user'`, *r.ConversationID).Scan(&messages); err != nil || messages != 1 {
		t.Fatalf("messages=%d err=%v", messages, err)
	}
	_, _ = d.Exec(`UPDATE findings SET evidence='changed evidence' WHERE id=$1`, fid)
	full, err = d.FindingRetestForConversation(ctx, *r.ConversationID)
	if err != nil || strings.Contains(string(full.Snapshot), "changed evidence") {
		t.Fatal("snapshot changed", err)
	}
	if err = d.RecordFindingRetestResult(ctx, *r.ConversationID, "fixed", "summary", "proof"); !errors.Is(err, ErrRetestNotRunning) {
		t.Fatal("pending accepted result", err)
	}
	if ok, err := d.StartFindingRetest(ctx, r.ID); err != nil || !ok {
		t.Fatalf("start=%t %v", ok, err)
	}
	if err := d.RecordFindingRetestResult(ctx, 0, "fixed", "summary", "proof"); !errors.Is(err, ErrRetestNotRunning) {
		t.Fatal("unscoped write accepted", err)
	}
	seedRetestVerification(t, d, *r.ConversationID)
	for range 2 {
		if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, "fixed", "修复验证通过", "正常对照可用，原触发条件失效"); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, "reproduced", "different", "proof"); !errors.Is(err, ErrRetestNotRunning) {
		t.Fatal("overwrote staged result", err)
	}
	if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, "fixed", "summary", "proof"); !errors.Is(err, ErrRetestNotRunning) {
		t.Fatal("overwrote sealed result", err)
	}
	f, _ := d.GetFinding(fid)
	if f.Status != FindingFixed || f.Evidence != "changed evidence" || f.Report != "" {
		t.Fatal("fixed retest did not update only triage", f)
	}
	next, _, created, err := d.CreateFindingRetest(ctx, fid, "second")
	if err != nil || !created || next.ID == r.ID {
		t.Fatalf("new history=%+v created=%t err=%v", next, created, err)
	}
	if err := d.FinishFindingRetest(next.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	rows, _ = d.ListFindingRetests(fid)
	if len(rows) != 2 || rows[0].Status != "failed" || rows[0].Error == "" || rows[1].Verdict != "fixed" {
		t.Fatal("missing verdict treated as successful", rows)
	}
}

func TestRetestDeletionAndRestart(t *testing.T) {
	d, fid := retestDB(t)
	r, c, _, err := d.CreateFindingRetest(t.Context(), fid, "delete")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteConversation(c.ID); err != nil {
		t.Fatal(err)
	}
	rows, _ := d.ListFindingRetests(fid)
	if len(rows) != 1 || rows[0].ConversationID != nil || rows[0].Status != "stopped" {
		t.Fatal(rows)
	}
	next, c2, created, err := d.CreateFindingRetest(t.Context(), fid, "restart")
	if err != nil || !created {
		t.Fatal("deleted session blocks retry", err)
	}
	if ok, err := d.StartFindingRetest(t.Context(), next.ID); err != nil || !ok {
		t.Fatal(err)
	}
	if err := d.RecoverFindingRetests(); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(next.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	full, _ := d.FindingRetestForConversation(t.Context(), c2.ID)
	if full.Status != "stopped" || full.FinishedAt == nil {
		t.Fatal("restart result overwritten", full)
	}
	if _, err := d.DeleteFinding(fid); err != nil {
		t.Fatal(err)
	}
	var count int
	_ = d.QueryRow(`SELECT count(*) FROM finding_retests WHERE id IN ($1,$2)`, r.ID, next.ID).Scan(&count)
	if count != 0 {
		t.Fatal("finding deletion did not cascade")
	}
	_ = d.DeleteConversation(c2.ID)
}

func TestRetestValidationAndRollback(t *testing.T) {
	d, fid := retestDB(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, _, err := d.CreateFindingRetest(ctx, fid, ""); err == nil {
		t.Fatal("cancelled creation succeeded")
	}
	for _, args := range [][3]string{{"unknown", "summary", "proof"}, {"fixed", " ", "proof"}, {"fixed", "summary", ""}, {"fixed", strings.Repeat("x", 16001), "proof"}} {
		if err := d.RecordFindingRetestResult(t.Context(), 0, args[0], args[1], args[2]); err == nil {
			t.Fatal("bad result accepted", args[0])
		}
	}
	r, c, _, err := d.CreateFindingRetest(t.Context(), fid, "snapshot")
	if err != nil {
		t.Fatal(err)
	}
	full, err := d.FindingRetestForConversation(t.Context(), c.ID)
	var snap map[string]json.RawMessage
	if err != nil || json.Unmarshal(full.Snapshot, &snap) != nil || len(snap["finding"]) == 0 {
		t.Fatal("invalid snapshot", err)
	}
	if r.Notes != "snapshot" {
		t.Fatal("notes lost")
	}
}

func TestRetestFixedTriageOnlyAfterSuccessfulCompletion(t *testing.T) {
	for _, tc := range []struct{ verdict, terminal, want string }{
		{"fixed", "completed", FindingFixed},
		{"fixed", "failed", FindingInProgress},
		{"fixed", "stopped", FindingInProgress},
		{"reproduced", "completed", FindingInProgress},
		{"inconclusive", "completed", FindingInProgress},
		{"", "completed", FindingInProgress},
	} {
		t.Run(tc.verdict+"/"+tc.terminal, func(t *testing.T) {
			d, fid := retestDB(t)
			if _, err := d.SetFindingStatus(fid, FindingInProgress); err != nil {
				t.Fatal(err)
			}
			r, c, _, err := d.CreateFindingRetest(t.Context(), fid, "check triage")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := d.StartFindingRetest(t.Context(), r.ID); err != nil {
				t.Fatal(err)
			}
			if tc.verdict != "" {
				if tc.verdict == "fixed" || tc.verdict == "reproduced" {
					seedRetestVerification(t, d, c.ID)
				}
				if err := d.RecordFindingRetestResult(t.Context(), c.ID, tc.verdict, "summary", "proof"); err != nil {
					t.Fatal(err)
				}
			}
			f, err := d.GetFinding(fid)
			if err != nil || f.Status != FindingInProgress {
				t.Fatal("staged verdict changed triage", err, f)
			}
			if err := d.FinishFindingRetest(r.ID, tc.terminal, ""); err != nil {
				t.Fatal(err)
			}
			f, err = d.GetFinding(fid)
			if err != nil || f.Status != tc.want || f.Evidence != "original evidence" {
				t.Fatalf("finding=%+v err=%v want=%s", f, err, tc.want)
			}
			// Re-delivering completion must not undo a later user decision.
			if _, err := d.SetFindingStatus(fid, FindingIgnored); err != nil {
				t.Fatal(err)
			}
			if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
				t.Fatal(err)
			}
			f, err = d.GetFinding(fid)
			if err != nil || f.Status != FindingIgnored {
				t.Fatal("replayed completion overwrote triage", err, f)
			}
		})
	}
}

// TestRetestPromotesEvidenceGrade 验证复测是「远端独立验证」的正规来源:
// reproduced/fixed 完成时升 remote_verified;inconclusive/失败/中断不升级。
func TestRetestPromotesEvidenceGrade(t *testing.T) {
	for _, tc := range []struct{ verdict, terminal, want string }{
		{"reproduced", "completed", EvidenceGradeRemoteVerified},
		{"fixed", "completed", EvidenceGradeRemoteVerified},
		{"inconclusive", "completed", EvidenceGradeSelfClaim},
		{"reproduced", "failed", EvidenceGradeSelfClaim},
		{"reproduced", "stopped", EvidenceGradeSelfClaim},
		{"", "completed", EvidenceGradeSelfClaim},
	} {
		t.Run(tc.verdict+"/"+tc.terminal, func(t *testing.T) {
			d, fid := retestDB(t)
			r, c, _, err := d.CreateFindingRetest(t.Context(), fid, "evidence grade")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := d.StartFindingRetest(t.Context(), r.ID); err != nil {
				t.Fatal(err)
			}
			if tc.verdict != "" {
				if tc.verdict == "fixed" || tc.verdict == "reproduced" {
					seedRetestVerification(t, d, c.ID)
				}
				if err := d.RecordFindingRetestResult(t.Context(), c.ID, tc.verdict, "summary", "proof"); err != nil {
					t.Fatal(err)
				}
			}
			if err := d.FinishFindingRetest(r.ID, tc.terminal, ""); err != nil {
				t.Fatal(err)
			}
			f, err := d.GetFinding(fid)
			if err != nil {
				t.Fatal(err)
			}
			if f.EvidenceGrade != tc.want {
				t.Fatalf("grade=%s want=%s (finding=%+v)", f.EvidenceGrade, tc.want, f)
			}
		})
	}
}

// TestRetestEvidenceGate 钉死 P0 证据门槛：模型自称 reproduced/fixed 不算数，
// 只有宿主在本次会话启动后写入的成功验证工具调用才作数。
// 对标 Xalgorix「代码优先于模型输出」——没有有效复现就强制降级待人工复核。
func TestRetestEvidenceGate(t *testing.T) {
	for _, tc := range []struct {
		name, activity, verdict, want, wantClaim, wantGrade string
	}{
		{"无验证活动/reproduced 降级", "none", "reproduced", "inconclusive", "reproduced", EvidenceGradeSelfClaim},
		{"无验证活动/fixed 降级", "none", "fixed", "inconclusive", "fixed", EvidenceGradeSelfClaim},
		{"有验证活动/reproduced 保留", "ok", "reproduced", "reproduced", "reproduced", EvidenceGradeRemoteVerified},
		{"有验证活动/fixed 保留", "ok", "fixed", "fixed", "fixed", EvidenceGradeRemoteVerified},
		{"仅元工具/降级", "meta", "reproduced", "inconclusive", "reproduced", EvidenceGradeSelfClaim},
		{"失败工具/降级", "failed", "reproduced", "inconclusive", "reproduced", EvidenceGradeSelfClaim},
		{"历史工具记录/降级", "historical", "reproduced", "inconclusive", "reproduced", EvidenceGradeSelfClaim},
		{"inconclusive 不受门槛影响", "none", "inconclusive", "inconclusive", "inconclusive", EvidenceGradeSelfClaim},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, fid := retestDB(t)
			r, c, _, err := d.CreateFindingRetest(t.Context(), fid, "evidence gate")
			if err != nil {
				t.Fatal(err)
			}
			if tc.activity == "historical" {
				_, _ = d.Exec(`INSERT INTO conversation_activities(conversation_id,worker,kind,tool,is_error,summary,created_at)
VALUES ($1,'retester','tool_result','Bash',false,'启动前旧验证',now()-interval '1 hour')`, c.ID)
			}
			if _, err := d.StartFindingRetest(t.Context(), r.ID); err != nil {
				t.Fatal(err)
			}
			switch tc.activity {
			case "ok":
				seedRetestVerification(t, d, c.ID)
			case "meta":
				_, _ = d.Exec(`INSERT INTO conversation_activities(conversation_id,worker,kind,tool,is_error,summary,created_at)
VALUES ($1,'retester','tool_result','get_finding_retest_context',false,'读上下文',now()+interval '1 second')`, c.ID)
			case "failed":
				_, _ = d.Exec(`INSERT INTO conversation_activities(conversation_id,worker,kind,tool,is_error,summary,created_at)
VALUES ($1,'retester','tool_result','Bash',true,'失败',now()+interval '1 second')`, c.ID)
			}
			if err := d.RecordFindingRetestResult(t.Context(), c.ID, tc.verdict, "summary", "proof"); err != nil {
				t.Fatal(err)
			}
			full, err := d.FindingRetestForConversation(t.Context(), c.ID)
			if err != nil {
				t.Fatal(err)
			}
			if full.Verdict != tc.want || full.ClaimedVerdict != tc.wantClaim {
				t.Fatalf("verdict=%s claimed=%s want=%s/%s", full.Verdict, full.ClaimedVerdict, tc.want, tc.wantClaim)
			}
			if full.Verdict != full.ClaimedVerdict && !strings.Contains(full.Evidence, "证据门槛降级") {
				t.Fatal("降级原因未写入 evidence")
			}
			// 降级后同样参数重放必须幂等（工具超时重试场景）。
			if err := d.RecordFindingRetestResult(t.Context(), c.ID, tc.verdict, "summary", "proof"); err != nil {
				t.Fatal("replay not idempotent", err)
			}
			if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
				t.Fatal(err)
			}
			f, _ := d.GetFinding(fid)
			if f.EvidenceGrade != tc.wantGrade {
				t.Fatalf("grade=%s want=%s", f.EvidenceGrade, tc.wantGrade)
			}
		})
	}
}
