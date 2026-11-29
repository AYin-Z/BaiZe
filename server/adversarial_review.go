package server

import (
	"context"
	"errors"
	"net/http"

	"github.com/Autumn-27/baize/db"
)

// adversarialExecutor, when set, runs an independent Review Agent (typically over
// A2A to a peer gateway, mirroring runPeerMemberTurn) to contest a proposed
// finding disposition. Production wiring sets it from configured peer/group state;
// tests inject a stub so the run endpoint works without an LLM connection.
// Returns the Review Agent's outcome (agree/disagree/inconclusive) and a reason.
type adversarialExecutor func(ctx context.Context, id int64, proposedStatus string) (outcome, reason string, err error)

// adversarialReview 提交一次独立 Review Agent 的对抗评审质疑结果，并按 Swarm
// 「验 = 对抗式评审」判据处置（见 db/adversarial_review.go）。
//
//	POST /api/exploration/findings/{id}/adversarial-review
//	请求体：{"outcome":"agree|disagree|inconclusive","proposed_status":"confirmed|false_positive","reason":"..."}
//
// 处置：agree→adopt（采纳定性）；disagree→retest（打回重验，状态回 pending +
// evidence_grade 降回 self_claim）；inconclusive→hold（保持待复核）。只降不升。
func (s *Server) adversarialReview(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad finding id")
		return
	}
	var body struct {
		Outcome        string `json:"outcome"`
		ProposedStatus string `json:"proposed_status"`
		Reason         string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	resp, status, err := s.applyAdversarialReview(r.Context(), id, body.Outcome, body.ProposedStatus, body.Reason)
	if err != nil {
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, status, resp)
}

// adversarialReviewRun 通过独立 Review Agent（复用 A2A/群聊触发，见 adversarialExecutor）
// 发起一次对抗评审质疑，拿到质疑结果后按判据处置。
//
//	POST /api/exploration/findings/{id}/adversarial-review/run
//	请求体：{"proposed_status":"confirmed|false_positive","reason":"..."}
//
// 未配置 Review Agent 执行器时返回 409。测试可注入 stub 以无 LLM 端到端跑通。
func (s *Server) adversarialReviewRun(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad finding id")
		return
	}
	var body struct {
		ProposedStatus string `json:"proposed_status"`
		Reason         string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	if s.adversarialExecutor == nil {
		writeErr(w, http.StatusConflict, "未配置对抗评审 Agent（Review Agent 执行器），请先在群聊/peer 侧配置")
		return
	}
	if body.ProposedStatus != db.FindingConfirmed && body.ProposedStatus != db.FindingFalsePositive {
		writeErr(w, http.StatusBadRequest, "proposed_status must be confirmed or false_positive")
		return
	}
	outcome, reviewReason, err := s.adversarialExecutor(r.Context(), id, body.ProposedStatus)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "对抗评审 Agent 失败: "+err.Error())
		return
	}
	merged := reviewReason
	if body.Reason != "" {
		if merged != "" {
			merged += "；"
		}
		merged += body.Reason
	}
	resp, status, err := s.applyAdversarialReview(r.Context(), id, outcome, body.ProposedStatus, merged)
	if err != nil {
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, status, resp)
}

// applyAdversarialReview 校验并应用一次对抗评审处置，两个端点共用。
func (s *Server) applyAdversarialReview(ctx context.Context, id int64, outcome, proposedStatus, reason string) (map[string]any, int, error) {
	if !db.ValidReviewOutcome(outcome) {
		return nil, http.StatusBadRequest, errors.New("bad outcome: " + outcome)
	}
	if proposedStatus != db.FindingConfirmed && proposedStatus != db.FindingFalsePositive {
		return nil, http.StatusBadRequest, errors.New("proposed_status must be confirmed or false_positive")
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if f == nil {
		return nil, http.StatusNotFound, errors.New("finding not found")
	}
	original := f.Status
	if original == "" {
		original = db.FindingPending
	}
	disposition, finalStatus, dispReason, resetGrade := db.EvaluateAdversarialReview(outcome, proposedStatus, original)

	applied := false
	switch disposition {
	case db.DispositionAdopt:
		applied, err = s.m.pg.ApplyAdversarialReview(ctx, id, finalStatus, false)
	case db.DispositionRetest:
		applied, err = s.m.pg.ApplyAdversarialReview(ctx, id, finalStatus, true)
	}
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if (disposition == db.DispositionAdopt || disposition == db.DispositionRetest) && !applied {
		return nil, http.StatusNotFound, errors.New("finding not found")
	}
	return map[string]any{
		"finding_id":      id,
		"outcome":         outcome,
		"disposition":     disposition,
		"final_status":    finalStatus,
		"reset_grade":     resetGrade,
		"reason":          dispReason,
		"applied":         applied,
		"reviewer_reason": reason,
	}, http.StatusOK, nil
}
