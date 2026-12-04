package server

import (
	"testing"

	"github.com/Autumn-27/baize/internal/llmrole"
)

// 本文件端到端覆盖「角色路由」的解析全链（无 DB 依赖）：
// 运营方把某个用途角色（chat/task/agent）绑定到某个 LLM 档位（profile），
// 解析器按 env 覆盖 → DB 绑定 → 回落全局 的优先序给出 profile id。
// 生产路径是 db.NewRoleResolver（读 llm_role_bindings）；这里用 llmrole.Static
// 等价模拟"DB 绑定已存在"，验证解析链本身不靠猜。

// TestRoleRoutingChainEnvWinsOverDBBinding 验证 env 覆盖优先于 DB 绑定。
func TestRoleRoutingChainEnvWinsOverDBBinding(t *testing.T) {
	env := llmrole.EnvOf(func(key string) string {
		if key == llmrole.RoleTask.EnvKey() {
			return "23" // 运营方用环境变量强制 task 角色跑 profile 23
		}
		return ""
	})
	dbBinding := llmrole.Static{llmrole.RoleTask: 7} // DB 里 task 绑的是 7

	res := llmrole.Chain(env, dbBinding)
	if got := res.Resolve(llmrole.RoleTask); got == nil || *got != 23 {
		t.Fatalf("env 绑定应优先于 DB 绑定，got %v", got)
	}
	// 未设 env 的角色仍走 DB 绑定
	if got := res.Resolve(llmrole.RoleChat); got != nil {
		t.Fatalf("未绑定角色应回落 nil，got %v", got)
	}
}

// TestRoleRoutingChainFallsBackToDBBinding env 未覆盖时，task 角色应解析到 DB 绑定。
func TestRoleRoutingChainFallsBackToDBBinding(t *testing.T) {
	dbBinding := llmrole.Static{llmrole.RoleTask: 7, llmrole.RoleAgent: 9}
	res := llmrole.Chain(llmrole.Env{}, dbBinding)

	if got := res.Resolve(llmrole.RoleTask); got == nil || *got != 7 {
		t.Fatalf("task 角色应解析到 DB 绑定 7，got %v", got)
	}
	if got := res.Resolve(llmrole.RoleAgent); got == nil || *got != 9 {
		t.Fatalf("agent 角色应解析到 DB 绑定 9，got %v", got)
	}
	// chat 未绑定 → nil → 调用方回落全局激活 profile
	if got := res.Resolve(llmrole.RoleChat); got != nil {
		t.Fatalf("未绑定的 chat 应回落 nil，got %v", got)
	}
	// 无效角色不解析（防御：模型或 UI 传错角色名）
	if got := res.Resolve(llmrole.Lookup("bogus")); got != nil {
		t.Fatalf("无效角色应返回 nil，got %v", got)
	}
}

// TestRoleRoutingChainEmptyChainReturnsNil 空链回落 nil（调用方用全局 profile）。
func TestRoleRoutingChainEmptyChainReturnsNil(t *testing.T) {
	res := llmrole.Chain()
	if got := res.Resolve(llmrole.RoleTask); got != nil {
		t.Fatalf("空链应回落 nil，got %v", got)
	}
}

// roleBindingServer 构造一个只带 role resolver 的 Server，并绕过 roleResolver 的
// 一次性初始化，直接注入指定的解析器——等价于生产里"DB 已有绑定"的解析结果。
func roleBindingServer(res llmrole.Resolver) *Server {
	s := &Server{m: &Manager{}}
	s.roleResolver() // 让 roleResOnce 先跑完（nil pg → env-only），之后可安全注入
	s.roleRes = res
	return s
}

// TestRoleProfilePrecedenceEndToEnd 验证 roleProfile 的完整优先序：
// agent 绑定（需 pg，这里以空 pg 表示未绑定）> pin > 角色绑定 > nil(全局)。
func TestRoleProfilePrecedenceEndToEnd(t *testing.T) {
	binding := llmrole.Static{llmrole.RoleTask: 7}

	// 无 agent 绑定、无 pin：应落到角色绑定 7。
	s := roleBindingServer(binding)
	if got := s.roleProfile(llmrole.RoleTask, "", nil); got == nil || *got != 7 {
		t.Fatalf("task 角色应解析到绑定 7，got %v", got)
	}

	// pin 优先于角色绑定：会话/任务显式指定的 profile 不被角色路由改写。
	pin := int64(42)
	if got := s.roleProfile(llmrole.RoleTask, "", &pin); got == nil || *got != 42 {
		t.Fatalf("pin 应优先于角色绑定，got %v", got)
	}

	// 未绑定角色 + 无 pin → nil（调用方回落全局激活 profile，行为不变）。
	if got := s.roleProfile(llmrole.RoleChat, "", nil); got != nil {
		t.Fatalf("未绑定角色应回落 nil，got %v", got)
	}

	// 角色绑定缺失（nil resolver）→ nil，不 panic。
	s2 := roleBindingServer(nil)
	if got := s2.roleProfile(llmrole.RoleTask, "", nil); got != nil {
		t.Fatalf("无解析器应回落 nil，got %v", got)
	}
}

// TestRoleProfileUnboundRoleDoesNotAffectOtherRoles 单角色绑定不影响其它角色路由。
func TestRoleProfileUnboundRoleDoesNotAffectOtherRoles(t *testing.T) {
	s := roleBindingServer(llmrole.Static{llmrole.RoleTask: 7})
	if got := s.roleProfile(llmrole.RoleTask, "", nil); got == nil || *got != 7 {
		t.Fatalf("已绑定角色应生效，got %v", got)
	}
	if got := s.roleProfile(llmrole.RoleChat, "", nil); got != nil {
		t.Fatalf("未绑定角色不应受 task 绑定影响，got %v", got)
	}
	if got := s.roleProfile(llmrole.RoleAgent, "", nil); got != nil {
		t.Fatalf("未绑定角色不应受 task 绑定影响，got %v", got)
	}
}
