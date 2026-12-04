package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/baize/db"
)

func nodeWithStateSummary(kind, state, summary string) *db.Node {
	p, _ := json.Marshal(map[string]any{"summary": summary})
	return &db.Node{Kind: kind, State: state, Payload: p}
}

func TestPlanReviewJaccard(t *testing.T) {
	cases := []struct {
		a, b string
		want string // "high" / "low"
	}{
		{"测试登录接口的SQL注入", "对登录接口做SQL注入测试", "high"},
		{"探测/admin目录", "探测/admin目录的备份文件", "high"},
		{"测试登录接口的SQL注入", "测试支付流程的越权访问", "low"},
		{"枚举子域名", "爆破SSH弱口令", "low"},
		{"正在探测 /api/v1 的认证绕过", "对 /api/v1 接口进行认证绕过探测", "high"},
		{"测试用户中心的越权", "测试订单中心的越权", "low"}, // 同机理不同目标：不应误伤
	}
	for _, c := range cases {
		score := planReviewJaccard(c.a, c.b)
		if c.want == "high" && score < planReviewSimilarity {
			t.Errorf("Jaccard(%q,%q)=%.2f 应 >= %.2f", c.a, c.b, score, planReviewSimilarity)
		}
		if c.want == "low" && score >= planReviewSimilarity {
			t.Errorf("Jaccard(%q,%q)=%.2f 应 < %.2f", c.a, c.b, score, planReviewSimilarity)
		}
		t.Logf("Jaccard(%q,%q)=%.3f", c.a, c.b, score)
	}
}

func TestPlanReviewRejectsBatchDuplicate(t *testing.T) {
	summaries := []string{
		"测试登录接口的SQL注入",
		"对登录接口做SQL注入测试", // 与第 0 条近似
		"枚举/static目录下的备份文件",
	}
	res := reviewPlannedIntents(summaries, nil)
	if len(res.Accepted) != 2 || res.Accepted[0] != 0 || res.Accepted[1] != 2 {
		t.Fatalf("应放行 0/2，拒绝批内重复的第 1 条，got accepted=%v reviewed=%+v", res.Accepted, res.Reviewed)
	}
	if res.Reviewed[1].Accepted || res.Reviewed[1].Reason == "" || res.Reviewed[1].Conflict == "" {
		t.Errorf("被拒条目应带理由+冲突对象，got %+v", res.Reviewed[1])
	}
}

func TestPlanReviewRejectsActiveIntentDuplicate(t *testing.T) {
	existing := []string{"正在探测 /api/v1 的认证绕过"}
	summaries := []string{"对 /api/v1 接口进行认证绕过探测", "测试文件上传的解析漏洞"}
	res := reviewPlannedIntents(summaries, existing)
	if len(res.Accepted) != 1 || res.Accepted[0] != 1 {
		t.Fatalf("应只放行第 1 条（拒绝与在跑意图重复的第 0 条），got %v", res.Accepted)
	}
}

func TestPlanReviewBatchCap(t *testing.T) {
	summaries := []string{"方向一", "方向二", "方向三", "方向四", "方向五", "方向六"}
	res := reviewPlannedIntents(summaries, nil)
	if len(res.Accepted) != planReviewMaxBatch {
		t.Fatalf("应只放行前 %d 条，got %d", planReviewMaxBatch, len(res.Accepted))
	}
	for i := planReviewMaxBatch; i < len(summaries); i++ {
		if res.Reviewed[i].Accepted || !strings.Contains(res.Reviewed[i].Reason, "超过上限") {
			t.Errorf("第 %d 条应被拒并说明超限，got %+v", i, res.Reviewed[i])
		}
	}
}

func TestPlanReviewActiveIntentSummaries(t *testing.T) {
	nodes := []*db.Node{
		nodeWithStateSummary(db.KindIntent, "open", "开放方向"),
		nodeWithStateSummary(db.KindIntent, "running", "在跑方向"),
		nodeWithStateSummary(db.KindIntent, "done", "已完成方向"),
		nodeWithStateSummary(db.KindFact, "open", "事实不是意图"),
		{Kind: db.KindIntent, State: "open", Payload: json.RawMessage(`not json`)},
		nil,
	}
	got := activeIntentSummaries(nodes)
	if len(got) != 2 || got[0] != "开放方向" || got[1] != "在跑方向" {
		t.Fatalf("只要 open/running 的 intent 摘要，got %v", got)
	}
}

func TestPlanReviewEmptyAndWhitespace(t *testing.T) {
	res := reviewPlannedIntents(nil, nil)
	if !res.Empty || len(res.Accepted) != 0 {
		t.Fatalf("空输入应标记 Empty，got %+v", res)
	}
	res = reviewPlannedIntents([]string{"   ", "有效方向"}, nil)
	if len(res.Accepted) != 1 || res.Accepted[0] != 1 {
		t.Fatalf("空白摘要应被拒，got %+v", res)
	}
}
