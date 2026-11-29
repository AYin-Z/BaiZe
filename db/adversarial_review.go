package db

import (
	"context"
	"strings"
)

// adversarial_review.go
//
// Swarm 对抗评审判据 —— 借强网论坛「AI 源生多智能体核心能力（Swarm 运行机制）」的
// 「验 = 对抗式评审：用另一个 Agent 质疑结论」，落到白泽 review-queue（self_claim
// 待人工复核）之上：把「人工批量确认/驳回」升级为「Review Agent 独立复核」。
//
// 全部为纯函数（无副作用、可单测），与 evidence_triage.go / evidence_chain.go 同风格。
// 核心原则：质疑结果只降不升（未证实只能降级），结论不一致 → 打回重验。

// ReviewOutcome 是独立 Review Agent 对一次定性决策的质疑结果。
const (
	ReviewOutcomeAgree        = "agree"        // 认可原定性
	ReviewOutcomeDisagree     = "disagree"     // 质疑成立，反对原定性
	ReviewOutcomeInconclusive = "inconclusive" // 无法定论（证据不足）
)

// AdversarialDisposition 是对抗评审的处置结果。
const (
	DispositionAdopt  = "adopt"  // 采纳原定性
	DispositionRetest = "retest" // 打回重验（结论不生效，恢复待复核 + 证据降级）
	DispositionHold   = "hold"   // 保持待复核（不采纳不重验，需人工复核）
)

// ValidReviewOutcome 报告 outcome 是否为已知的质疑结果。
func ValidReviewOutcome(s string) bool {
	switch s {
	case ReviewOutcomeAgree, ReviewOutcomeDisagree, ReviewOutcomeInconclusive:
		return true
	}
	return false
}

// ValidAdversarialDisposition 报告 disposition 是否为已知的处置。
func ValidAdversarialDisposition(s string) bool {
	switch s {
	case DispositionAdopt, DispositionRetest, DispositionHold:
		return true
	}
	return false
}

// EvaluateAdversarialReview 根据 Review Agent 的质疑结果处置一次定性决策。
//
// outcome：Review Agent 结论（agree / disagree / inconclusive）。
// proposedStatus：待执行的定性（confirmed / false_positive），由 review-queue 的
// 「确认/驳回」意图决定。
// originalStatus：质疑前的状态（通常 pending / self_claim 的待复核行）。
//
// 返回 (disposition, finalStatus, reason, resetGrade)：
//   - agree     → adopt,  proposedStatus（采纳定性），resetGrade=false
//   - disagree  → retest, FindingPending（打回重验：结论不生效，恢复待处理），
//     resetGrade=true（证据等级降回 self_claim，不可再自称已独立验证）
//   - inconclusive → hold, originalStatus（保持待复核，需人工裁决），resetGrade=false
//   - 未知 outcome → hold, originalStatus（保守：不擅自定性），resetGrade=false
//
// 只降不升：无论质疑结论如何，绝不把 finding 提升到比质疑前更高的可信度；
// 打回重验时证据等级强制回到 self_claim。
func EvaluateAdversarialReview(outcome, proposedStatus, originalStatus string) (disposition, finalStatus, reason string, resetGrade bool) {
	switch outcome {
	case ReviewOutcomeAgree:
		return DispositionAdopt, proposedStatus, "Review Agent 认可原定性，采纳", false
	case ReviewOutcomeDisagree:
		return DispositionRetest, FindingPending, "Review Agent 质疑成立，打回重验（结论不生效，证据降回待验证）", true
	case ReviewOutcomeInconclusive:
		return DispositionHold, originalStatus, "Review Agent 无法定论，保持待复核（需人工裁决）", false
	default:
		return DispositionHold, originalStatus, "无效质疑结果，保守保持待复核", false
	}
}

// ApplyAdversarialReview 在单事务内应用一次对抗评审处置：更新 finding 状态
// （复用 SetFindingStatusTx 以登记状态变更推送），并可选地重置证据等级为
// self_claim（打回重验时结论不可信，降回待验证，不能继续自称已独立验证）。
// 返回 found=漏洞是否存在（不存在不报错、不计数，与 SetFindingsStatusBatch 一致）。
func (d *DB) ApplyAdversarialReview(ctx context.Context, id int64, status string, resetGrade bool) (found bool, err error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }() //nolint:errcheck // 提交成功后回滚是 no-op
	_, found, _, _, err = SetFindingStatusTx(ctx, tx, id, status)
	if err != nil {
		return found, err
	}
	if !found {
		return false, nil
	}
	if resetGrade {
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET evidence_grade=$2 WHERE id=$1`, id, EvidenceGradeSelfClaim); err != nil {
			return found, err
		}
	}
	if err := tx.Commit(); err != nil {
		return found, err
	}
	return found, nil
}

// ParseReviewOutcome 从独立 Review Agent 的回复文本解析出对抗评审结论
// （agree / disagree / inconclusive）与原因。设计为可单测纯函数。
//
// 解析优先级（保守起见，否定/质疑优先——歧义时宁可偏向「打回重验」这一只降不升
// 的安全动作）：先匹配 disagree（质疑成立），再 match agree（认可），最后 match
// inconclusive（无法定论）。无法解析时返回 ("", 全文)，由调用方保守处置。
func ParseReviewOutcome(text string) (outcome, reason string) {
	s := strings.TrimSpace(text)
	if s == "" {
		return "", ""
	}
	low := strings.ToLower(s)
	// 明确否定/质疑优先（最保守）。"不同意"须先于"同意"匹配（子串包含）。
	for _, kw := range []string{
		"disagree", "不同意", "不认可", "不赞同", "质疑成立", "质疑", "反对", "打回",
		"推翻", "驳回", "不成立", "reject",
	} {
		if strings.Contains(low, kw) {
			return ReviewOutcomeDisagree, s
		}
	}
	for _, kw := range []string{
		"agree", "认可", "同意", "赞成", "赞同", "采纳", "支持定性", "确认成立", "成立",
	} {
		if strings.Contains(low, kw) {
			return ReviewOutcomeAgree, s
		}
	}
	for _, kw := range []string{
		"inconclusive", "无法定论", "证据不足", "无法判断", "无法确定", "不确定",
		"存疑", "无法确认", "无法给出", "待定",
	} {
		if strings.Contains(low, kw) {
			return ReviewOutcomeInconclusive, s
		}
	}
	return "", s
}
