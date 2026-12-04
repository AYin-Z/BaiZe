package agent

// ============================================================================
// Plan Review · 规划评审回路（代码级，不额外调用模型）
//
// planner 每轮自己判目标、自己派意图——此前只有 prompt 里写"不要重复派"，
// 全凭模型自觉。本文件在 add_intent 落库前加一道确定性评审：
//   1. 批量上限：单轮最多 4 条（与 planner prompt 的"最多 4 个"对齐，代码层强制）；
//   2. 批内重复：同一次提交里意图摘要近似重复 → 只留第一条；
//   3. 与在跑/排队意图重复：和 open/running 意图摘要近似重复 → 拒绝。
//
// 关键设计：拒绝不是静默丢弃——每条被拒意图都带【具体理由 + 冲突对象】回喂给
// 模型（add_intent 返回的 review 字段），形成"评审→回喂→重规划"的回路。
// 纯函数、零依赖、无外部 IO，CI 可直接单测；不烧 LLM token。
//
// 边界：只拦"明显重复/超限"，不判方向好坏——方向质量仍由 planner 负责，
// 评审器不越权当第二个规划者。相似度用归一化后的 bigram Jaccard，中文/英文
// 通吃，避免字符串包含关系误判（"测试登录"vs"测试登录接口"算近似，
// "测试登录"vs"测试支付"不算）。
// ============================================================================

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/Autumn-27/baize/db"
)

// planReviewMaxBatch 单轮意图上限（与 planner prompt 一致）。
const planReviewMaxBatch = 4

// planReviewSimilarity 判为"近似重复"的 bigram Jaccard 阈值。
// 0.46 为实测标定值：同义改写 0.47+，不同机理方向 <0.1，"同机理不同目标"约 0.455。
// 注意这两组分数接近，阈值是按当前语料标定的；被误拦时模型下一轮调整措辞即可重派。
const planReviewSimilarity = 0.46

// PlanReviewItem 是一条被评审意图的回告。
type PlanReviewItem struct {
	Index    int     `json:"index"`              // 在提交数组中的下标
	Accepted bool    `json:"accepted"`           // 是否放行落库
	Reason   string  `json:"reason,omitempty"`   // 拒绝理由（已回喂模型）
	Conflict string  `json:"conflict,omitempty"` // 冲突的既有/批内意图摘要
	Score    float64 `json:"score,omitempty"`    // 命中相似度（便于调试阈值）
}

// PlanReviewResult 是一轮 add_intent 的评审结论。
type PlanReviewResult struct {
	Reviewed []PlanReviewItem `json:"reviewed"` // 逐条结论（与提交数组等长同序）
	Accepted []int            `json:"accepted"` // 放行条目的下标（顺序）
	Empty    bool             `json:"empty,omitempty"`
}

// planReviewNormalize 归一化意图摘要：小写、去标点空白、压连续空白，保留中日韩/字母/数字。
func planReviewNormalize(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		} else if b.Len() > 0 {
			b.WriteByte(' ')
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// planReviewBigrams 生成 rune bigram 集合。短串（<2 rune）退化为单字集合，
// 避免空集导致除法异常。中文按字 bigram，英文按字符 bigram（足以识别同义改写）。
func planReviewBigrams(s string) map[string]bool {
	rs := []rune(planReviewNormalize(s))
	set := map[string]bool{}
	if len(rs) == 0 {
		return set
	}
	if len(rs) == 1 {
		set[string(rs)] = true
		return set
	}
	for i := 0; i+1 < len(rs); i++ {
		if rs[i] == ' ' && rs[i+1] == ' ' {
			continue
		}
		set[string(rs[i:i+2])] = true
	}
	if len(set) == 0 {
		set[string(rs)] = true
	}
	return set
}

// planReviewJaccard 两个字符串的 bigram Jaccard 相似度（0..1）。
func planReviewJaccard(a, b string) float64 {
	x, y := planReviewBigrams(a), planReviewBigrams(b)
	if len(x) == 0 || len(y) == 0 {
		return 0
	}
	inter := 0
	for k := range x {
		if y[k] {
			inter++
		}
	}
	union := len(x) + len(y) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

// planReviewFindDuplicate 在候选集里找与 summary 近似重复的一项，返回 (摘要, 相似度, 是否命中)。
// existing 传既有 open/running 意图的摘要（可空）。
func planReviewFindDuplicate(summary string, existing []string) (string, float64, bool) {
	best, bestScore := "", 0.0
	for _, e := range existing {
		if e == "" {
			continue
		}
		if score := planReviewJaccard(summary, e); score > bestScore {
			best, bestScore = e, score
		}
	}
	return best, bestScore, bestScore >= planReviewSimilarity
}

// reviewPlannedIntents 评审一批意图，返回逐条结论 + 放行下标。
// summaries 是候选摘要（与 items 等长）；existing 是本任务 open/running 意图的摘要。
// 批内前序已放行的条目也会加入去重基准（后出现的近似项被拒）。
func reviewPlannedIntents(summaries []string, existing []string) PlanReviewResult {
	res := PlanReviewResult{Reviewed: make([]PlanReviewItem, len(summaries))}
	if len(summaries) == 0 {
		res.Empty = true
		return res
	}
	batchPool := append([]string(nil), existing...)
	if len(summaries) > planReviewMaxBatch {
		// 超限：只评审前 N 条，其余显式拒绝（不让模型以为提交成功）。
		for i := planReviewMaxBatch; i < len(summaries); i++ {
			res.Reviewed[i] = PlanReviewItem{
				Index: i, Accepted: false,
				Reason: fmt.Sprintf("本轮意图数 %d 超过上限 %d，此条未提交；请只保留最高价值的 %d 条，其余下一轮再派", len(summaries), planReviewMaxBatch, planReviewMaxBatch),
			}
		}
	}
	limit := len(summaries)
	if limit > planReviewMaxBatch {
		limit = planReviewMaxBatch
	}
	for i := 0; i < limit; i++ {
		s := strings.TrimSpace(summaries[i])
		if s == "" {
			res.Reviewed[i] = PlanReviewItem{Index: i, Reason: "summary 为空，拒绝提交"}
			continue
		}
		if conflict, score, dup := planReviewFindDuplicate(s, batchPool); dup {
			res.Reviewed[i] = PlanReviewItem{
				Index: i, Accepted: false, Conflict: conflict, Score: score,
				Reason: fmt.Sprintf("与已有/本轮已接受的意图「%s」近似重复（相似度 %.2f），拒绝重复派单；请换一个本质不同的方向，或确认该方向已被覆盖后结束本轮", truncReview(conflict, 60), score),
			}
			continue
		}
		res.Reviewed[i] = PlanReviewItem{Index: i, Accepted: true}
		res.Accepted = append(res.Accepted, i)
		batchPool = append(batchPool, s) // 批内后续条目以本条为去重基准
	}
	sort.Ints(res.Accepted)
	return res
}

// truncReview 截长摘要用于回告文案（避免 review 字段撑爆模型上下文）。
func truncReview(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// activeIntentSummaries 取本任务 open/running 意图的摘要，作为评审去重基准。
// nodes 传 ts.ListByKind(db.KindIntent, ...)；best-effort：坏 payload 跳过。
func activeIntentSummaries(nodes []*db.Node) []string {
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if n == nil || n.Kind != db.KindIntent || (n.State != "open" && n.State != "running") {
			continue
		}
		var p map[string]any
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		if s, ok := p["summary"].(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}
