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

func TestParseReviewOutcome(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{"english agree", "agree: 证据链完整，认可定性", ReviewOutcomeAgree},
		{"english disagree", "disagree: 证据不足，不可复现", ReviewOutcomeDisagree},
		{"english inconclusive", "inconclusive: 无法定论", ReviewOutcomeInconclusive},
		{"chinese agree", "认可：证据链完整", ReviewOutcomeAgree},
		{"chinese agree 同意", "我同意该定性，证据充分", ReviewOutcomeAgree},
		{"chinese disagree 质疑", "质疑成立：不可复现", ReviewOutcomeDisagree},
		{"chinese disagree 反对", "反对，这是误报", ReviewOutcomeDisagree},
		{"chinese 不同意 guard", "不同意，结论不成立", ReviewOutcomeDisagree},
		{"chinese 打回", "打回重验", ReviewOutcomeDisagree},
		{"chinese inconclusive", "无法定论，证据不足", ReviewOutcomeInconclusive},
		{"chinese 存疑", "存疑，需人工复核", ReviewOutcomeInconclusive},
		{"empty", "", ""},
		{"no marker", "这是一段无关的回复，没有结论词", ""},
	}
	for _, c := range cases {
		got, _ := ParseReviewOutcome(c.text)
		if got != c.want {
			t.Errorf("%s: outcome=%q want %q (text=%q)", c.name, got, c.want, c.text)
		}
	}
}
