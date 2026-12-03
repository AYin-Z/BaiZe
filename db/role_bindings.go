package db

import (
	"context"
	"fmt"
	"time"

	"github.com/Autumn-27/baize/internal/llmrole"
)

// RoleBinding 是一行角色路由绑定：某个用途角色固定跑在哪个 LLM 档位（profile）上。
// ProfileID 为 nil 表示该角色未绑定 —— 解析时回落到全局激活 profile。
type RoleBinding struct {
	Role      string    `json:"role"`
	ProfileID *int64    `json:"profile_id,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ListRoleBindings 返回全部角色绑定的解析结果（role -> profile id）。
// 返回的 map 永不为 nil，便于调用方直接当 llmrole.Static 用。
func (d *DB) ListRoleBindings(ctx context.Context) (map[llmrole.Role]*int64, error) {
	out := make(map[llmrole.Role]*int64)
	rows, err := d.QueryContext(ctx, `SELECT role, profile_id FROM llm_role_bindings`)
	if err != nil {
		return nil, fmt.Errorf("list role bindings: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var role string
		var profileID *int64
		if err := rows.Scan(&role, &profileID); err != nil {
			return nil, fmt.Errorf("scan role binding: %w", err)
		}
		if r := llmrole.Lookup(role); r.Valid() && profileID != nil && *profileID > 0 {
			out[r] = profileID
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate role bindings: %w", err)
	}
	return out, nil
}

// RoleBindings returns the profile id currently bound to one role, or nil when the
// role is unknown, unbound, or bound to a non-positive id. Invalid roles are
// rejected here rather than downstream so a typo cannot bind profile to nowhere.
func (d *DB) RoleBindings(ctx context.Context, role llmrole.Role) *int64 {
	if !role.Valid() {
		return nil
	}
	var profileID *int64
	err := d.QueryRowContext(ctx, `SELECT profile_id FROM llm_role_bindings WHERE role=$1`, string(role)).Scan(&profileID)
	if err != nil || profileID == nil || *profileID <= 0 {
		return nil
	}
	return profileID
}

// SetRoleBinding binds role to profileID, or clears the binding when profileID is
// nil. When profileID points at a profile that does not exist the foreign key
// rejects the write, so a UI cannot route a role at a deleted profile.
func (d *DB) SetRoleBinding(ctx context.Context, role llmrole.Role, profileID *int64) error {
	if !role.Valid() {
		return fmt.Errorf("unknown role %q: valid roles are %s, %s, %s",
			role, llmrole.RoleChat, llmrole.RoleTask, llmrole.RoleAgent)
	}
	if profileID == nil || *profileID <= 0 {
		// Unbinding is a plain delete: the row's absence IS the "unbound" answer.
		_, err := d.ExecContext(ctx, `DELETE FROM llm_role_bindings WHERE role=$1`, string(role))
		if err != nil {
			return fmt.Errorf("unbind role %s: %w", role, err)
		}
		return nil
	}
	_, err := d.ExecContext(ctx, `
		INSERT INTO llm_role_bindings (role, profile_id)
		VALUES ($1, $2)
		ON CONFLICT (role) DO UPDATE SET
			profile_id = EXCLUDED.profile_id,
			updated_at = now()`,
		string(role), *profileID)
	if err != nil {
		return fmt.Errorf("bind role %s to profile %d: %w", role, *profileID, err)
	}
	return nil
}

// RoleResolver adapts *DB to llmrole.Resolver. The Resolver interface has no
// context parameter, so the resolver captures the caller's context once — the
// server builds one per request path, which is the context that path will log
// and cancel under.
type RoleResolver struct {
	DB  *DB
	ctx context.Context
}

// NewRoleResolver builds a DB-backed llmrole.Resolver bound to ctx.
func NewRoleResolver(d *DB, ctx context.Context) RoleResolver {
	return RoleResolver{DB: d, ctx: ctx}
}

// Resolve implements llmrole.Resolver: the role's bound profile id, or nil to
// let the caller fall back to the globally active profile.
func (r RoleResolver) Resolve(role llmrole.Role) *int64 {
	if r.DB == nil {
		return nil
	}
	return r.DB.RoleBindings(r.ctx, role)
}
