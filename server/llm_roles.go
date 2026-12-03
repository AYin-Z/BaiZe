package server

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Autumn-27/baize/db"
	"github.com/Autumn-27/baize/internal/llmrole"
)

// Role routing (成本治理) picks the LLM profile per *usage role*: an
// interactive chat turn, an unattended background task, and a delegated
// sub-agent are three different cost/latency profiles, and today all three
// resolve to whichever profile happens to be globally active.
//
// Precedence inside roleProfile:
//
//	pin (this conversation / this task)   -> most specific, always wins
//	agent binding (agents.llm_profile_id) -> per-agent override
//	role binding (env, then database)     -> NEW: per-usage-role default
//	nil -> the globally active profile     -> pre-role behaviour
//
// A nil answer is load-bearing: it means "keep doing what we always did", so
// turning role routing on can never break a deployment that has not configured
// it. See internal/llmrole for the role vocabulary.

// roleResolver returns the cached role→profile resolver. Environment bindings win
// over database bindings, which lets a deployment route roles without touching
// the schema. Captured once: the resolver is immutable (the env values are read
// per call, the DB read is per Resolve), so caching it costs no freshness.
func (s *Server) roleResolver() llmrole.Resolver {
	s.roleResOnce.Do(func() {
		resolvers := []llmrole.Resolver{llmrole.Env{}}
		if s.m.pg != nil {
			resolvers = append(resolvers, db.NewRoleResolver(s.m.pg, context.Background()))
		}
		s.roleRes = llmrole.Chain(resolvers...)
	})
	return s.roleRes
}

// roleProfile resolves the profile id one usage role should run on, or nil to
// fall back to the globally active profile. Pin and agent binding are unchanged
// semantics; the role binding is consulted only when neither is present.
func (s *Server) roleProfile(role llmrole.Role, agentKey string, pinID *int64) *int64 {
	if eff := s.effectiveProfileForAgent(agentKey, pinID); eff != nil {
		return eff
	}
	if res := s.roleResolver(); res != nil {
		return res.Resolve(role)
	}
	return nil
}

// llmRoleDTO describes one role's current routing decision for the UI: what is
// bound, which profile it names, and whether the answer came from the database
// or from an environment override.
func (s *Server) llmRoleDTO(role llmrole.Role, pg *db.DB) map[string]any {
	dto := map[string]any{
		"role":       string(role),
		"label":      role.Label(),
		"env_key":    role.EnvKey(),
		"profile":    nil,
		"profile_id": nil,
		"source":     "none",
	}
	id, fromEnv := s.resolveRoleWithSource(role)
	if id == nil {
		return dto
	}
	dto["profile_id"] = *id
	dto["source"] = "env"
	if !fromEnv {
		dto["source"] = "binding"
	}
	if pg != nil {
		if p, err := pg.ProfileByID(*id); err == nil && p != nil {
			dto["profile"] = map[string]any{
				"id":         p.ID,
				"name":       p.Name,
				"format":     p.Format,
				"model":      p.Model,
				"is_default": p.IsDefault,
			}
		}
	}
	return dto
}

// resolveRoleWithSource splits a resolution into its id and whether the
// environment (rather than the database) supplied it, for audit copy in the UI.
func (s *Server) resolveRoleWithSource(role llmrole.Role) (*int64, bool) {
	// (llmrole.Env{}) needs parentheses: T{}.Method() is not parseable at
	// statement position in Go.
	if id := (llmrole.Env{}).Resolve(role); id != nil {
		return id, true
	}
	res := s.roleResolver()
	if res == nil {
		return nil, false
	}
	return res.Resolve(role), false
}

// pgListRoleBindings renders the three usage roles with their current routing.
func (s *Server) pgListRoleBindings(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	out := make([]map[string]any, 0, len(llmrole.All()))
	for _, role := range llmrole.All() {
		out = append(out, s.llmRoleDTO(role, pg))
	}
	writeJSON(w, http.StatusOK, map[string]any{"roles": out})
}

// pgSaveRoleBinding binds one role to a profile, or unbinds it when profile_id is
// absent or null. Role routing is a configuration act, so the answer reports
// what the role now resolves to — the UI does not need a second round trip.
func (s *Server) pgSaveRoleBinding(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var body struct {
		Role      string `json:"role"`
		ProfileID *int64 `json:"profile_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法 JSON: "+err.Error())
		return
	}
	role := llmrole.Lookup(body.Role)
	if !role.Valid() {
		writeErr(w, http.StatusBadRequest,
			"未知角色 "+body.Role+"：可用角色为 chat（交互对话）、task（后台任务）、agent（子代理）")
		return
	}
	profileID := body.ProfileID
	if profileID != nil && *profileID <= 0 {
		profileID = nil // a non-positive id means "unbind", never profile 0
	}
	if profileID != nil {
		if _, err := pg.ProfileByID(*profileID); err != nil {
			writeErr(w, http.StatusBadRequest, "该模型档位不存在: "+err.Error())
			return
		}
	}
	if err := pg.SetRoleBinding(r.Context(), role, profileID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"role": s.llmRoleDTO(role, pg)})
}
