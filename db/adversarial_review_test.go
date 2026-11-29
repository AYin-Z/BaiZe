package db

import "testing"

// Swarm 对抗评审判据单测：验证同意/质疑/无法定论三类处置，只降不升原则。

func TestEvaluateAdversarialReviewAgree(t *testing.T) {
	// Review Agent 认可 → 采纳定性（confirmed）。
	disp, final, reason, reset := EvaluateAdversarialReview(ReviewOutcomeAgree, FindingConfirmed, FindingPending)
	if disp != DispositionAdopt || final != FindingConfirmed || reason == "" || reset {
		t.Errorf("agree: got disp=%q final=%q reset=%v reason=%q", disp, final, reset, reason)
	}
}

func TestEvaluateAdversarialReviewDisagree(t *testing.T) {
	// Review Agent 质疑成立 → 打回重验：状态回待处理 + 证据等级降回 self_claim。
	disp, final, reason, reset := EvaluateAdversarialReview(ReviewOutcomeDisagree, FindingConfirmed, FindingPending)
	if disp != DispositionRetest || final != FindingPending || reason == "" || !reset {
		t.Errorf("disagree: got disp=%q final=%q reset=%v reason=%q", disp, final, reset, reason)
	}
}

func TestEvaluateAdversarialReviewInconclusive(t *testing.T) {
	// 无法定论 → 保持待复核（不改状态、不重置证据等级）。
	disp, final, _, reset := EvaluateAdversarialReview(ReviewOutcomeInconclusive, FindingFalsePositive, FindingPending)
	if disp != DispositionHold || final != FindingPending || reset {
		t.Errorf("inconclusive: got disp=%q final=%q reset=%v", disp, final, reset)
	}
}

func TestEvaluateAdversarialReviewUnknown(t *testing.T) {
	// 未知 outcome → 保守保持待复核（不擅自定性）。
	disp, final, _, reset := EvaluateAdversarialReview("totally_bogus", FindingConfirmed, FindingPending)
	if disp != DispositionHold || final != FindingPending || reset {
		t.Errorf("unknown: got disp=%q final=%q reset=%v", disp, final, reset)
	}
}

func TestEvaluateAdversarialReviewOnlyDowngrade(t *testing.T) {
	// 只降不升：disagree 时绝不提升可信度——状态回 pending、重置证据等级。
	disp, _, _, reset := EvaluateAdversarialReview(ReviewOutcomeDisagree, FindingConfirmed, FindingConfirmed)
	if disp != DispositionRetest || !reset {
		t.Errorf("disagree on confirmed should retest + reset grade: disp=%q reset=%v", disp, reset)
	}
}

func TestValidReviewOutcomeAndDisposition(t *testing.T) {
	if !ValidReviewOutcome(ReviewOutcomeAgree) || !ValidReviewOutcome(ReviewOutcomeDisagree) || !ValidReviewOutcome(ReviewOutcomeInconclusive) {
		t.Error("known outcomes should be valid")
	}
	if ValidReviewOutcome("nope") {
		t.Error("unknown outcome should be invalid")
	}
	if !ValidAdversarialDisposition(DispositionAdopt) || !ValidAdversarialDisposition(DispositionRetest) || !ValidAdversarialDisposition(DispositionHold) {
		t.Error("known dispositions should be valid")
	}
	if ValidAdversarialDisposition("nope") {
		t.Error("unknown disposition should be invalid")
	}
}
