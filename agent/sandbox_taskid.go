package agent

// ============================================================================
// P1 架构级沙箱 · M0 执行环境证据关联（D5 taskID 注入）
//
// 差距清单 P4「执行环境关联」挂起项的核心：工具执行在 norma 内部，无法注入
// taskID 环境，导致"沙箱/工作负载 ID ↔ 任务 ID"断链，事后审计无法从 OS 事件
// 回溯到具体任务。
//
// M0 落地路径（零 fork、零回归）：norma SDK 的 Bash 工具通过
// `ToolContext.Env`（tool.go:44）把 extra "KEY=VALUE" 层进子进程 env（withEnv，
// os/exec 按 key 去重保留 last → 覆盖继承值）。白泽在 guardedTool.Call 执行前
// 往 tc.Env 注入 `BAIZE_TASK_ID=<taskID>[/<intentID>]`，即打通：
//   Bash 子进程 env.BAIZE_TASK_ID  ⇄  OperationLedger.operation_id=taskID|tool|sha256[:8]
// 执行环境证据与任务证据同键关联（taskID 段一致）。
//
// 边界：
//   - 仅 ctx 有任务归属（RunInfo.TaskID>0）时注入；chat/测试无 taskID 不注入，
//     避免污染全局环境；
//   - BAIZE_TASK_ID 是【只读身份标记】，非特权——子进程可读到、可覆盖自己的
//     env，但审计据此归因。真正隔离（D2/D4 Job Object/landlock/资源限制）属 M2，
//     需自实现 Bash 工具，另立。
// ============================================================================

import "strconv"

// bazeTaskIDVar 是注入 Bash 子进程环境的任务归属变量（执行环境证据）。
const bazeTaskIDVar = "BAIZE_TASK_ID"

// ensureBazeTaskID 给 env 追加 BAIZE_TASK_ID=<taskID>[/<intentID>]。
// 若已存在则原样返回（同一 tc 复用安全，不累积重复项）。
// taskID<=0 不注入（无任务归属，返回原 env）。
func ensureBazeTaskID(env []string, taskID, intentID int64) []string {
	if taskID <= 0 {
		return env
	}
	val := strconv.FormatInt(taskID, 10)
	if intentID > 0 {
		val += "/" + strconv.FormatInt(intentID, 10)
	}
	for _, e := range env {
		if len(e) > len(bazeTaskIDVar) && e[:len(bazeTaskIDVar)] == bazeTaskIDVar && e[len(bazeTaskIDVar)] == '=' {
			return env // 已注入
		}
	}
	return append(env, bazeTaskIDVar+"="+val)
}

// bazeTaskIDFromEnv 从进程 env 读回 BAIZE_TASK_ID（审计/测试用）。
func bazeTaskIDFromEnv(env []string) string {
	for _, e := range env {
		if len(e) > len(bazeTaskIDVar) && e[:len(bazeTaskIDVar)] == bazeTaskIDVar && e[len(bazeTaskIDVar)] == '=' {
			return e[len(bazeTaskIDVar)+1:]
		}
	}
	return ""
}
