// Package llmrole implements role-based LLM routing (成本治理).
//
// A system that sends every call — an interactive chat turn, a long background
// task, and a swarm of delegated sub-agents — to one single "active" profile
// cannot spend money where it matters and save it where it doesn't. This
// package splits LLM traffic into three *usage roles* and lets each role bind
// its own profile (model 档位):
//
//	chat   交互对话 — a human is waiting; favour the strongest available model.
//	task   后台任务 — unattended runs; a cheaper model is usually good enough.
//	agent  子代理/委派 — spawned in bulk by delegate_task, so per-call cost
//	         compounds fastest here.
//
// Resolution is layered and fail-open: a role with no binding resolves to nil,
// which means "fall back to the global active profile" — exactly the pre-role
// behaviour. So enabling role routing can never break an existing deployment;
// it only adds a more specific answer when one is configured.
//
// Bindings are declared by a Resolver (database, environment, or both chained).
// Environment overrides are useful for a deployment that wants role routing
// without any database schema at all:
//
//	ARTEX_LLM_ROLE_CHAT_PROFILE_ID   = 3
//	ARTEX_LLM_ROLE_TASK_PROFILE_ID   = 7
//	ARTEX_LLM_ROLE_AGENT_PROFILE_ID  = 7
package llmrole

import (
	"os"
	"sort"
	"strconv"
	"strings"
)

// Role is one usage category of LLM traffic. Only the three declared values are
// legal; anything else is rejected by Lookup/Valid so a typo cannot silently
// create a fourth route.
type Role string

const (
	RoleChat  Role = "chat"
	RoleTask  Role = "task"
	RoleAgent Role = "agent"

	envPrefix = "ARTEX_LLM_ROLE_"
	envSuffix = "_PROFILE_ID"
)

// all is the canonical, ordered role list used for enumeration.
var all = []Role{RoleChat, RoleTask, RoleAgent}

// All returns every legal role in canonical order.
func All() []Role {
	out := make([]Role, len(all))
	copy(out, all)
	return out
}

// Lookup parses s into a Role. It is case-insensitive and trims whitespace, but
// returns "" for anything unknown — callers treat "" as "no binding".
func Lookup(s string) Role {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case string(RoleChat):
		return RoleChat
	case string(RoleTask):
		return RoleTask
	case string(RoleAgent):
		return RoleAgent
	default:
		return ""
	}
}

// Valid reports whether r is one of the declared roles.
func (r Role) Valid() bool { return Lookup(string(r)) == r }

// Label is the user-facing Chinese name, for UI copy and audit text.
func (r Role) Label() string {
	switch r {
	case RoleChat:
		return "交互对话"
	case RoleTask:
		return "后台任务"
	case RoleAgent:
		return "子代理"
	default:
		return string(r)
	}
}

// EnvKey returns the environment variable that binds this role to a profile id:
// ARTEX_LLM_ROLE_CHAT_PROFILE_ID / _TASK_ / _AGENT_.
func (r Role) EnvKey() string { return envPrefix + strings.ToUpper(string(r)) + envSuffix }

// Resolver answers "which profile, if any, is bound to this role". A nil result
// is meaningful: it means "unbound, use the caller's fallback".
type Resolver interface {
	Resolve(role Role) *int64
}

// profileIDFromEnv parses one role's env binding. Values must be positive
// integers; anything else is treated as unset so a malformed variable degrades
// to the fallback rather than selecting profile 0 (which is never a real id).
func profileIDFromEnv(v string) *int64 {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return nil
	}
	return &n
}

// Env resolves roles from environment variables. It is stateless and safe for
// concurrent use; variables are re-read on every call, so a test (or a
// deployment manager) can change the routing without a restart.
type Env struct{}

// Resolve returns the profile id bound to role via role.EnvKey, or nil.
func (Env) Resolve(role Role) *int64 {
	if !role.Valid() {
		return nil
	}
	return profileIDFromEnv(os.Getenv(role.EnvKey()))
}

// EnvOf returns an Env resolver whose variables come from lookup instead of the
// process environment. lookup is typically a map read; passing nil yields an
// all-nil resolver.
func EnvOf(lookup func(key string) string) *StaticEnv {
	if lookup == nil {
		lookup = func(string) string { return "" }
	}
	return &StaticEnv{lookup: lookup}
}

// StaticEnv is an Env resolver over an injectable lookup, for tests and for
// callers that already hold a configuration map.
type StaticEnv struct {
	lookup func(string) string
}

// Resolve returns the profile id bound to role via the injected lookup, or nil.
func (s *StaticEnv) Resolve(role Role) *int64 {
	if !role.Valid() {
		return nil
	}
	return profileIDFromEnv(s.lookup(role.EnvKey()))
}

// Static resolves roles from a fixed role→profile-id map (0 or absent = unbound).
// Zero value is usable and resolves everything to nil.
type Static map[Role]int64

// Resolve returns the bound profile id, or nil when the role is unknown, absent
// from the map, or mapped to a non-positive id.
func (s Static) Resolve(role Role) *int64 {
	if !role.Valid() {
		return nil
	}
	if id, ok := s[role]; ok && id > 0 {
		return &id
	}
	return nil
}

// Chain tries resolvers in order and returns the first non-nil answer. An empty
// chain resolves to nil.
func Chain(resolvers ...Resolver) Resolver {
	return &chain{resolvers: resolvers}
}

type chain struct{ resolvers []Resolver }

// Resolve asks each resolver in order, stopping at the first binding found.
func (c *chain) Resolve(role Role) *int64 {
	for _, r := range c.resolvers {
		if r == nil {
			continue
		}
		if id := r.Resolve(role); id != nil {
			return id
		}
	}
	return nil
}

// SortedKeys returns the sorted string names of the bound roles in m, for stable
// JSON/audit output.
func SortedKeys(m map[Role]int64) []string {
	out := make([]string, 0, len(m))
	for r, id := range m {
		if !r.Valid() || id <= 0 {
			continue
		}
		out = append(out, string(r))
	}
	sort.Strings(out)
	return out
}
