package db

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/baize/internal/llmrole"
)

func roleBindingsCleanup(t *testing.T, d *DB) {
	t.Helper()
	ctx := context.Background()
	if _, err := d.ExecContext(ctx, `DELETE FROM llm_role_bindings`); err != nil {
		t.Fatalf("cleanup llm_role_bindings: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_role_bindings`)
	})
}

// newRoleTestProfile creates a throwaway profile for a role-binding test and
// registers its deletion. Profiles are named uniquely per run so parallel tests
// on a shared dev database never collide.
func newRoleTestProfile(t *testing.T, d *DB) int64 {
	t.Helper()
	id, err := d.SaveProfile(&LLMProfile{
		Name:    fmt.Sprintf("role-test-%d", time.Now().UnixNano()),
		Format:  "openai",
		Model:   "gpt-4o",
		APIKey:  "sk-role-test",
		BaseURL: "http://127.0.0.1:1",
	})
	if err != nil {
		t.Fatalf("save profile: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteProfile(id) })
	return id
}

func TestRoleBindingsBindAndUnbind(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	roleBindingsCleanup(t, d)

	id := newRoleTestProfile(t, d)

	// Unbound is nil, not zero: the caller must fall back, not select profile 0.
	if got := d.RoleBindings(ctx, llmrole.RoleChat); got != nil {
		t.Fatalf("unbound role resolved to %d, want nil", *got)
	}

	if err := d.SetRoleBinding(ctx, llmrole.RoleChat, &id); err != nil {
		t.Fatalf("bind chat: %v", err)
	}
	got := d.RoleBindings(ctx, llmrole.RoleChat)
	if got == nil || *got != id {
		t.Fatalf("bound chat = %v, want %d", got, id)
	}

	// Rebinding overwrites rather than duplicating (role is the primary key).
	other := newRoleTestProfile(t, d)
	if err := d.SetRoleBinding(ctx, llmrole.RoleChat, &other); err != nil {
		t.Fatalf("rebind chat: %v", err)
	}
	got = d.RoleBindings(ctx, llmrole.RoleChat)
	if got == nil || *got != other {
		t.Fatalf("rebound chat = %v, want %d", got, other)
	}

	listed, err := d.ListRoleBindings(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if listed == nil {
		t.Fatal("ListRoleBindings must return a non-nil map")
	}
	if p := listed[llmrole.RoleChat]; p == nil || *p != other {
		t.Fatalf("listed chat = %v, want %d", p, other)
	}
	if p := listed[llmrole.RoleAgent]; p != nil {
		t.Fatalf("agent listed as %v, want unbound", *p)
	}

	if err := d.SetRoleBinding(ctx, llmrole.RoleChat, nil); err != nil {
		t.Fatalf("unbind chat: %v", err)
	}
	if got := d.RoleBindings(ctx, llmrole.RoleChat); got != nil {
		t.Fatalf("after unbind chat = %v, want nil", *got)
	}
}

func TestRoleBindingsRejectBadInput(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	roleBindingsCleanup(t, d)

	id := newRoleTestProfile(t, d)

	// An undeclared role must be refused here, not silently dropped downstream.
	if err := d.SetRoleBinding(ctx, llmrole.Role("boss"), &id); err == nil {
		t.Fatal("SetRoleBinding accepted an unknown role")
	}
	if got := d.RoleBindings(ctx, llmrole.Role("boss")); got != nil {
		t.Fatalf("unknown role resolved to %d, want nil", *got)
	}
	if got := d.RoleBindings(ctx, ""); got != nil {
		t.Fatalf("empty role resolved to %d, want nil", *got)
	}

	// A missing profile is refused by the foreign key — a routing rule must never
	// point at nothing.
	missing := int64(99999999)
	if err := d.SetRoleBinding(ctx, llmrole.RoleTask, &missing); err == nil {
		t.Fatal("SetRoleBinding accepted a nonexistent profile id")
	}
	// Non-positive ids are treated as "unbind", not as profile 0.
	zero := int64(0)
	if err := d.SetRoleBinding(ctx, llmrole.RoleTask, &zero); err != nil {
		t.Fatalf("zero id should unbind, got %v", err)
	}
	if got := d.RoleBindings(ctx, llmrole.RoleTask); got != nil {
		t.Fatalf("zero id left binding %v, want nil", *got)
	}
}

func TestRoleBindingsResolverAndCascade(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	roleBindingsCleanup(t, d)

	id := newRoleTestProfile(t, d)

	resolver := NewRoleResolver(d, ctx)
	if !implementsResolver(resolver) {
		t.Fatal("RoleResolver does not implement llmrole.Resolver")
	}
	if got := resolver.Resolve(llmrole.RoleAgent); got != nil {
		t.Fatalf("unbound agent = %v, want nil", *got)
	}
	if err := d.SetRoleBinding(ctx, llmrole.RoleAgent, &id); err != nil {
		t.Fatalf("bind agent: %v", err)
	}
	if got := resolver.Resolve(llmrole.RoleAgent); got == nil || *got != id {
		t.Fatalf("resolver agent = %v, want %d", got, id)
	}

	// Deleting the profile clears the binding (ON DELETE SET NULL) instead of
	// leaving the role pointed at a ghost — routing falls back, it never errors.
	if err := d.DeleteProfile(id); err != nil {
		t.Fatalf("delete profile: %v", err)
	}
	if got := d.RoleBindings(ctx, llmrole.RoleAgent); got != nil {
		t.Fatalf("after profile delete agent = %v, want nil", *got)
	}
	if got := resolver.Resolve(llmrole.RoleAgent); got != nil {
		t.Fatalf("after profile delete resolver = %v, want nil", *got)
	}

	// A nil *DB resolver degrades to nil rather than panicking.
	var nilResolver RoleResolver
	if got := nilResolver.Resolve(llmrole.RoleChat); got != nil {
		t.Fatalf("nil DB resolver = %v, want nil", *got)
	}
}

// implementsResolver proves compile-time satisfaction of llmrole.Resolver.
func implementsResolver(r any) bool {
	_, ok := r.(interface {
		Resolve(llmrole.Role) *int64
	})
	return ok
}
