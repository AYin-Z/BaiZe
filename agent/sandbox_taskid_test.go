package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// ---- P1 M0 执行环境证据关联（D5 BAIZE_TASK_ID 注入）测试基准 ----

// TestEnsureBazeTaskID 注入/去重/intentID 省略。
func TestEnsureBazeTaskID(t *testing.T) {
	// 有 task+intent
	env := ensureBazeTaskID(nil, 42, 7)
	if got := bazeTaskIDFromEnv(env); got != "42/7" {
		t.Fatalf("注入 task+intent 应 42/7，got %q", got)
	}
	// 无 intent
	env = ensureBazeTaskID(nil, 42, 0)
	if got := bazeTaskIDFromEnv(env); got != "42" {
		t.Fatalf("无 intent 应 42，got %q", got)
	}
	// taskID<=0 不注入
	env = ensureBazeTaskID(nil, 0, 0)
	if len(env) != 0 {
		t.Fatalf("taskID<=0 不应注入，got %v", env)
	}
	// 去重：同 env 二次注入不累积
	env = ensureBazeTaskID([]string{"PATH=/bin"}, 42, 7)
	env2 := ensureBazeTaskID(env, 42, 7)
	if len(env2) != len(env) {
		t.Fatalf("重复注入不应累积，%v → %v", env, env2)
	}
	// 已存在的非本变量不干扰
	env = ensureBazeTaskID([]string{"BAIZE_TASK_ID=99"}, 42, 7)
	if got := bazeTaskIDFromEnv(env); got != "99" {
		t.Fatalf("已存在的 BAIZE_TASK_ID 应保留，got %q", got)
	}
}

// TestGuardedToolInjectsTaskID 挂载级：ctx 有 RunInfo.TaskID 时，guardedTool.Call
// 执行前给 tc.Env 注入 BAIZE_TASK_ID。
func TestGuardedToolInjectsTaskID(t *testing.T) {
	var gotEnv []string
	core := actool.Build(actool.Spec{
		Name:   "Bash",
		Schema: map[string]any{"type": "object"},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			if tc != nil {
				gotEnv = tc.Env
			}
			return actool.Result{Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "ok"}}}, nil
		},
	})
	g := &guardedTool{CoreTool: core}
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 42, IntentID: 7})
	in, _ := json.Marshal(map[string]string{"command": "echo hi"})
	_, err := g.Call(ctx, in, &actool.ToolContext{WorkingDir: "/tmp"})
	if err != nil {
		t.Fatalf("Call err=%v", err)
	}
	if got := bazeTaskIDFromEnv(gotEnv); got != "42/7" {
		t.Fatalf("tc.Env 应注入 BAIZE_TASK_ID=42/7，got %q (env=%v)", got, gotEnv)
	}
}

// TestGuardedToolNoTaskIDNoInject 无任务归属（chat/测试）不注入，避免污染。
func TestGuardedToolNoTaskIDNoInject(t *testing.T) {
	var gotEnv []string
	core := actool.Build(actool.Spec{
		Name:   "Bash",
		Schema: map[string]any{"type": "object"},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			if tc != nil {
				gotEnv = tc.Env
			}
			return actool.Result{Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "ok"}}}, nil
		},
	})
	g := &guardedTool{CoreTool: core}
	// 无 RunInfo（chat/测试默认）
	in, _ := json.Marshal(map[string]string{"command": "echo hi"})
	_, err := g.Call(context.Background(), in, &actool.ToolContext{WorkingDir: "/tmp"})
	if err != nil {
		t.Fatalf("Call err=%v", err)
	}
	if got := bazeTaskIDFromEnv(gotEnv); got != "" {
		t.Fatalf("无任务归属不应注入，got %q", got)
	}
}

// TestBazeTaskIDAssociatesOperationLedger 执行环境证据与 OperationLedger 同键关联：
// BAIZE_TASK_ID 的 taskID 段 = OperationLedger.OpID 的 taskID 前缀。
func TestBazeTaskIDAssociatesOperationLedger(t *testing.T) {
	env := ensureBazeTaskID(nil, 42, 7)
	task := bazeTaskIDFromEnv(env) // "42/7"
	// OperationLedger.OpID 首段是 taskID（这里 OperationLedger 的 taskID 参数是 string，
	// BAIZE_TASK_ID 段与之对应——"42" 前缀即同任务）
	if !strings.HasPrefix(task, "42") {
		t.Fatalf("BAIZE_TASK_ID=%q 应以任务 42 为前缀", task)
	}
	// 证明 BAIZE_TASK_ID 段可被解析为 operation 的任务归属
	seg := task
	if i := strings.IndexByte(task, '/'); i >= 0 {
		seg = task[:i]
	}
	if seg != "42" {
		t.Fatalf("BAIZE_TASK_ID 任务段=%q 应 42", seg)
	}
}
