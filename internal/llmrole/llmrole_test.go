package llmrole

import (
	"testing"
)

func TestLookupAcceptsOnlyDeclaredRoles(t *testing.T) {
	cases := map[string]Role{
		"chat":   RoleChat,
		" Chat ": RoleChat, // trimmed + case-insensitive
		"TASK":   RoleTask,
		"Agent":  RoleAgent,
		"":       "",
		"boss":   "",
		"chat ":  RoleChat,
		"admin":  "",
	}
	for in, want := range cases {
		if got := Lookup(in); got != want {
			t.Errorf("Lookup(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidAndLabel(t *testing.T) {
	if !RoleChat.Valid() || !RoleTask.Valid() || !RoleAgent.Valid() {
		t.Fatal("declared roles must be valid")
	}
	if (Role("nonsense")).Valid() {
		t.Fatal("unknown role must not be valid")
	}
	if RoleChat.Label() != "交互对话" || RoleTask.Label() != "后台任务" || RoleAgent.Label() != "子代理" {
		t.Errorf("unexpected labels: %q %q %q", RoleChat.Label(), RoleTask.Label(), RoleAgent.Label())
	}
	if RoleChat.Label() == RoleTask.Label() {
		t.Error("labels must be distinct")
	}
}

func TestEnvKeyNaming(t *testing.T) {
	want := map[Role]string{
		RoleChat:  "ARTEX_LLM_ROLE_CHAT_PROFILE_ID",
		RoleTask:  "ARTEX_LLM_ROLE_TASK_PROFILE_ID",
		RoleAgent: "ARTEX_LLM_ROLE_AGENT_PROFILE_ID",
	}
	for role, key := range want {
		if role.EnvKey() != key {
			t.Errorf("EnvKey(%s) = %q, want %q", role, role.EnvKey(), key)
		}
	}
}

func TestEnvResolveFromProcessEnv(t *testing.T) {
	t.Setenv(RoleTask.EnvKey(), "7")
	t.Setenv(RoleAgent.EnvKey(), "  ") // blank -> unbound
	var r Resolver = Env{}

	if id := r.Resolve(RoleTask); id == nil || *id != 7 {
		t.Fatalf("Resolve(task) = %v, want 7", id)
	}
	if id := r.Resolve(RoleAgent); id != nil {
		t.Fatalf("Resolve(agent) = %v, want nil for blank env", *id)
	}
	if id := r.Resolve(RoleChat); id != nil {
		t.Fatalf("Resolve(chat) = %v, want nil when env unset", *id)
	}
	if id := r.Resolve(Role("nope")); id != nil {
		t.Fatalf("Resolve(unknown) = %v, want nil", *id)
	}
}

func TestEnvRejectsMalformedValues(t *testing.T) {
	// Surrounding whitespace is tolerated (trimmed) — hand-written env files often
	// carry it — so the blank-padded case is asserted separately below.
	for _, bad := range []string{"0", "-3", "abc", "1.5", "0x7"} {
		r := EnvOf(func(key string) string {
			if key == RoleChat.EnvKey() {
				return bad
			}
			return ""
		})
		if id := r.Resolve(RoleChat); id != nil {
			t.Errorf("value %q accepted as %d; must be rejected", bad, *id)
		}
	}
	// Whitespace around a valid id is trimmed, not rejected.
	padded := EnvOf(func(key string) string {
		if key == RoleChat.EnvKey() {
			return " 7 "
		}
		return ""
	})
	if id := padded.Resolve(RoleChat); id == nil || *id != 7 {
		t.Fatalf("padded value resolved to %v, want 7", id)
	}
}

func TestEnvOfPositiveValue(t *testing.T) {
	r := EnvOf(func(key string) string {
		if key == RoleChat.EnvKey() {
			return "42"
		}
		return ""
	})
	id := r.Resolve(RoleChat)
	if id == nil || *id != 42 {
		t.Fatalf("Resolve(chat) = %v, want 42", id)
	}
	if r == nil || r.Resolve(RoleTask) != nil {
		t.Fatal("unset role must resolve to nil")
	}
	// A nil lookup degrades to an all-nil resolver rather than panicking.
	if allNil := EnvOf(nil); allNil.Resolve(RoleChat) != nil {
		t.Fatal("nil lookup must resolve to nil")
	}
}

func TestStaticResolve(t *testing.T) {
	s := Static{RoleTask: 9}
	if id := s.Resolve(RoleTask); id == nil || *id != 9 {
		t.Fatalf("Resolve(task) = %v, want 9", id)
	}
	if id := s.Resolve(RoleChat); id != nil {
		t.Fatalf("Resolve(chat) = %v, want nil when absent", *id)
	}
	// Non-positive ids count as unbound, so a zeroed map behaves as "no routing".
	zero := Static{RoleChat: 0}
	if id := zero.Resolve(RoleChat); id != nil {
		t.Fatalf("Resolve(chat) = %v, want nil for id 0", *id)
	}
	var empty Static
	if id := empty.Resolve(RoleAgent); id != nil {
		t.Fatal("zero-value Static must resolve to nil")
	}
}

func TestChainPrecedence(t *testing.T) {
	env := EnvOf(func(key string) string {
		if key == RoleChat.EnvKey() {
			return "3"
		}
		return ""
	})
	none := Static{}
	if id := Chain(env, none).Resolve(RoleChat); id == nil || *id != 3 {
		t.Fatalf("Chain resolved %v, want 3 from the first resolver", id)
	}
	// Nil resolvers are skipped, and an exhausted chain yields nil.
	if id := Chain(nil, none).Resolve(RoleChat); id != nil {
		t.Fatalf("Chain(nil, none) = %v, want nil", *id)
	}
	if id := Chain().Resolve(RoleTask); id != nil {
		t.Fatalf("empty Chain = %v, want nil", *id)
	}
	// The last resort wins when the earlier one is unbound.
	if id := Chain(none, env).Resolve(RoleChat); id == nil || *id != 3 {
		t.Fatalf("fallback chain resolved %v, want 3", id)
	}
}

func TestSortedKeysIgnoresUnbound(t *testing.T) {
	keys := SortedKeys(map[Role]int64{RoleAgent: 1, RoleChat: 2, RoleTask: 0})
	if len(keys) != 2 || keys[0] != "agent" || keys[1] != "chat" {
		t.Fatalf("SortedKeys = %v, want [agent chat]", keys)
	}
}

func TestAllIsStableAndComplete(t *testing.T) {
	got := All()
	want := []Role{RoleChat, RoleTask, RoleAgent}
	if len(got) != len(want) {
		t.Fatalf("All() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("All()[%d] = %v, want %v", i, got[i], want[i])
		}
	}
	// All() must return a copy: mutating it must not corrupt the canonical list.
	got[0] = Role("mutated")
	if All()[0] != RoleChat {
		t.Fatal("All() must not expose its backing slice")
	}
}
