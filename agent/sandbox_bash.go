package agent

// P1 M2：沙箱化 Bash 执行通道（万总拍板选 A——自实现 SandboxBash 替换执行通道）。
//
// 背景：Bash 工具执行在 norma SDK 内部（tool/bash.go 的 runBashSync/runBashManaged 里
// exec.CommandContext），白泽只能配置 tc.Env，拿不到进程创建点——因此 Job Object /
// landlock / 资源限制（P1 方案 C 的 D2/D4）无法施加，SDK 的隔离只有 setDetached
// （进程组）+ treeKill（树杀）+ 50MiB 输出上限。
//
// 本文件自实现一个 SandboxBash（Name 保持 "Bash"，替换 SDK 的 NewBash()），核心：
//   - 前台同步：自 spawn + 沙箱隔离（Windows Job Object / Unix 进程组+Pdeathsig）
//     + BAIZE_TASK_ID（复用 M0）+ 超时即杀（fail-closed 收紧，不再转后台）。
//   - 显式后台：委托 SDK tc.Tasks（保持 TaskOutput/TaskStop/TaskList 联动不破坏）。
//   - 超时转后台：禁用（转后台=脱离沙箱约束继续跑=逃逸窗口，超时即杀更安全）。
//
// 隔离强度说明（如实记录，不夸大）：
//   - Windows：Job Object（KILL_ON_JOB_CLOSE + 进程内存/活动进程/进程时间上限），
//     CREATE_SUSPENDED + Assign + ResumeThread 消除 race（无逃逸窗口）。
//   - Unix：Setpgid（进程组）+ Pdeathsig（父死子杀）+ 超时 treeKill。
//     landlock/rlimit 需 Linux 真机验证（M1，当前 Windows 环境只交叉编译）——留待后续。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// sandboxCatastrophicBash 复刻 SDK 的 safety floor：一类不可逆破坏命令，无论
// 权限模式如何都硬 deny。这是 SDK 的 NFR-10，白泽不能更松。
var sandboxCatastrophicBash = []*regexp.Regexp{
	regexp.MustCompile(`\brm\s+(-[a-zA-Z]*\s+)*-[a-zA-Z]*[rf][a-zA-Z]*\s+(-[a-zA-Z]+\s+)*/(\s|$)`), // rm -rf /
	regexp.MustCompile(`:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;`),                               // fork bomb
	regexp.MustCompile(`\bmkfs\.\w+\s+/dev/`),                                                      // format a device
	regexp.MustCompile(`\bdd\b[^\n]*\bof=/dev/(sd|nvme|hd)`),                                       // overwrite a disk
}

// NewSandboxBash 构建沙箱化 Bash 工具（P1 M2）。Name 保持 "Bash" 以维持
// agent 的工具选择逻辑、收尾隐藏（Settlement.DisabledTools["Bash"]）与
// intentdrift 的 sdkInjectedTools 一致性——仅底层执行通道换成沙箱前台。
func NewSandboxBash() actool.CoreTool {
	props := map[string]any{
		"command":    map[string]any{"type": "string", "description": "The shell command to execute."},
		"timeout_ms": map[string]any{"type": "integer", "description": "Timeout in ms (default 120000, max 600000)."},
	}
	desc := "Executes a shell command in the working directory and returns combined stdout and stderr. Use for running tests, builds, package managers, and git. Prefer the dedicated file tools for file work."
	prompt := "The command runs through the shell, so you are not limited to one command: chain steps with && or ;, use pipes, and pass multi-line scripts or heredocs. For anything beyond a simple one-liner — loops, parsing, string/JSON handling, HTTP logic, computation — prefer writing a short script (Python, Node, shell, etc.) and executing it (e.g. via a heredoc or by writing a file then running it) rather than forcing everything into a single command. A timeout (default 120s, max 600s) applies. Avoid commands needing interactive input."
	if !actool.BackgroundTasksDisabled() {
		props["run_in_background"] = map[string]any{
			"type":        "boolean",
			"description": "Run in the background and return immediately; read its output later with TaskOutput or Read, and you are notified when it completes.",
		}
		desc += " Set run_in_background to return immediately and read the output later."
	}
	return actool.Build(actool.Spec{
		Name:        "Bash",
		Description: desc,
		Prompt:      prompt,
		Schema: map[string]any{
			"type":       "object",
			"properties": props,
			"required":   []any{"command"},
		},
		Permissions: sandboxBashPermissions,
		Run:         runSandboxBash,
	})
}

// sandboxBashPermissions 复刻 SDK 的 bashPermissions：catastrophicBash 硬 deny，
// 其余 ask（PermissionMode.Bypass 下 SDK 可能不调用，但作为安全地板保留）。
func sandboxBashPermissions(_ context.Context, input json.RawMessage, _ permission.Context) permission.Decision {
	var in struct {
		Command string `json:"command"`
	}
	_ = json.Unmarshal(input, &in)
	for _, re := range sandboxCatastrophicBash {
		if re.MatchString(in.Command) {
			return permission.Denied("denied: command appears irreversibly destructive and is blocked by the safety floor")
		}
	}
	return permission.AskUser("run shell command: " + in.Command)
}

// runSandboxBash 是 SandboxBash 的 Run。分流：
//   - 显式 run_in_background + tc.Tasks 可用 + 后台未禁用 → 委托 SDK 后台（TaskOutput 联动）。
//   - 否则（默认前台）→ 沙箱前台（自 spawn + 隔离 + 超时即杀）。
func runSandboxBash(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Command         string `json:"command"`
		TimeoutMS       int    `json:"timeout_ms"`
		RunInBackground bool   `json:"run_in_background"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	if strings.TrimSpace(in.Command) == "" {
		return actool.Errorf("Error: command is required"), nil
	}
	timeout := 120 * time.Second
	if in.TimeoutMS > 0 {
		timeout = time.Duration(in.TimeoutMS) * time.Millisecond
		if timeout > 600*time.Second {
			timeout = 600 * time.Second
		}
	}
	// 兜底：guardedTool.Call 已在执行前注入 BAIZE_TASK_ID（assembly.go），这里
	// 再按 ctx 幂等确保一次，防绕过守护壳直接调用本工具（防御纵深，同键不重复）。
	if tc != nil {
		if ri := RunInfoFrom(ctx); ri.TaskID > 0 {
			tc.Env = ensureBazeTaskID(tc.Env, ri.TaskID, ri.IntentID)
		}
	}
	if in.RunInBackground && tc != nil && tc.Tasks != nil && !actool.BackgroundTasksDisabled() {
		return runSandboxBashBackground(ctx, tc, in.Command, timeout)
	}
	return runSandboxBashForeground(ctx, tc, in.Command, timeout)
}

// runSandboxBashForeground 沙箱前台：自 spawn + 沙箱隔离 + 超时即杀（不转后台）。
// 与 SDK runBashSync 等价，但进程创建点由白泽掌控（可加 Job Object / landlock），
// 且超时从"转后台继续跑"收紧为"即杀整棵树"（fail-closed）。
func runSandboxBashForeground(ctx context.Context, tc *actool.ToolContext, command string, timeout time.Duration) (actool.Result, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	shell, flags := sandboxShellCmd()
	cmd := exec.CommandContext(cctx, shell, append(flags, command)...)
	if tc != nil {
		cmd.Dir = tc.WorkingDir
		cmd.Env = sandboxBashEnv(tc)
	}

	// 沙箱隔离（平台特定）：Windows Job Object / Unix 进程组+Pdeathsig。
	sb := newSandboxProc()
	if err := sb.prepare(cmd); err != nil {
		return actool.Errorf("Error: sandbox prepare: " + err.Error()), nil
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Start(); err != nil {
		sb.release()
		return actool.Errorf(fmt.Sprintf("Error: failed to run: %v", err)), nil
	}
	// attach：把进程挂进沙箱（Job Object assign / 资源限制落位）。失败即杀整树兜底。
	if err := sb.attach(cmd); err != nil {
		sb.kill()
		_ = cmd.Wait()
		sb.release()
		return actool.Errorf("Error: sandbox attach: " + err.Error()), nil
	}
	waitErr := cmd.Wait()
	sb.release() // KILL_ON_JOB_CLOSE：job 关闭即杀任何残留（防泄漏）

	out := actool.Capture(tc, buf.String())
	if cctx.Err() == context.DeadlineExceeded {
		sb.kill() // 超时即杀整棵树（不再转后台——转后台=脱离沙箱约束=逃逸窗口）
		return actool.Errorf(out + fmt.Sprintf("\n\n[command timed out after %s]", timeout)), nil
	}
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			if out == "" {
				out = "(no output)"
			}
			return actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, ee.ExitCode())), nil
		}
		return actool.Errorf(fmt.Sprintf("%s\n\n[failed to run: %v]", out, waitErr)), nil
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	return actool.Text(out), nil
}

// runSandboxBashBackground 显式后台：委托 SDK tc.Tasks（保持 TaskOutput 联动）。
// 后台任务本就用 SDK 的 setDetached（进程组）+ treeKill + 50MiB 输出上限隔离；
// 主动 run_in_background 是 agent 显式请求，非攻击者逃逸载体，委托可接受。
func runSandboxBashBackground(_ context.Context, tc *actool.ToolContext, command string, _ time.Duration) (actool.Result, error) {
	spec := actool.SpawnSpec{
		Command:     command,
		Kind:        actool.KindBash,
		WorkingDir:  tc.WorkingDir,
		Description: sandboxShort(command),
		Env:         tc.Env,
	}
	t, err := tc.Tasks.Spawn(spec)
	if err != nil {
		return actool.Errorf("Error: failed to start background command: " + err.Error()), nil
	}
	tc.Tasks.Background(t.ID)
	return actool.Text(fmt.Sprintf(
		"Running in background as %s. Output file: %s\nUse TaskOutput{task_id:%q} or Read to read its output; you are notified when it completes.",
		t.ID, t.OutputPath, t.ID)), nil
}

// sandboxBashEnv 构造子进程 env：withEnv(tc.Env)（os/exec 按 key 去重保留 last，
// 覆盖继承值），并兜底 ensureBazeTaskID——guardedTool.Call 已在执行前注入过，
// 这里再确保一次，防止绕过守护壳直接调用本工具的路径漏注入。
func sandboxBashEnv(tc *actool.ToolContext) []string {
	var extra []string
	if tc != nil {
		extra = tc.Env
	}
	extra = ensureBazeTaskID(extra, 0, 0) // taskID<=0 时 no-op；有值则幂等
	// P0-2（2026-12-04，对照 GHSA-9fqx-7xv3-gj58 第三段「持久化」）：
	// agent 子进程用独立 HOME，隔离 .pth/.curlrc/.bashrc/.gitconfig 等 dotfile
	// 跨任务投毒——所有 agent 共享一个可写 HOME 等价于「同实例所有客户共享的
	// 一小块内存」，写入的钩子会被后续任务自动加载。任务归属 → 按任务隔离
	// （同任务复用、跨任务不共享）；无归属（chat/测试）→ 进程级临时（每次唯一）。
	// 继承环境里的旧 HOME/XDG_* 一并过滤，避免重复 key（os/exec 不去重）。
	if home := sandboxHomeDir(tc); home != "" {
		extra = append(extra,
			"HOME="+home,
			"XDG_CONFIG_HOME="+home,
			"XDG_CACHE_HOME="+home,
		)
	}
	base := os.Environ()
	out := make([]string, 0, len(base)+len(extra))
	for _, kv := range base {
		k := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			k = kv[:i]
		}
		if k == "HOME" || k == "XDG_CONFIG_HOME" || k == "XDG_CACHE_HOME" || k == "XDG_DATA_HOME" {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, extra...)
	return out
}

// sandboxHomeDir 计算 agent 子进程的独立 HOME 目录（P0-2 HOME 隔离）。
// 有任务归属（BAIZE_TASK_ID>0）→ <系统临时>/baize-home-<taskID>（同任务复用、
// 跨任务不共享，dotfile 投毒止于本任务）；无归属 → 每次 MkdirTemp 唯一（投毒不
// 跨调用）。返回 "" 表示无法创建——调用方不设置 HOME（继承值已被过滤，无风险）。
func sandboxHomeDir(tc *actool.ToolContext) string {
	if tc != nil {
		if id := bazeTaskIDFromEnv(tc.Env); id != "" && id != "0" {
			dir := filepath.Join(os.TempDir(), "baize-home-"+id)
			if err := os.MkdirAll(dir, 0o700); err == nil {
				return dir
			}
		}
	}
	if d, err := os.MkdirTemp("", "baize-home-"); err == nil {
		return d
	}
	return ""
}

// sandboxShellCmd 复刻 SDK shellCmd：Windows 用 PowerShell -NoProfile -NonInteractive
// -Command（用户 profile 不能注入 banner/prompt、无人值守不挂起），Unix 用 bash -c。
func sandboxShellCmd() (string, []string) {
	if runtime.GOOS == "windows" {
		return "powershell", []string{"-NoProfile", "-NonInteractive", "-Command"}
	}
	return "bash", []string{"-c"}
}

// sandboxShort 复刻 SDK short：命令截断为紧凑单行标签。
func sandboxShort(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 60 {
		return s[:57] + "..."
	}
	return s
}

// SandboxedDefaultTools 返回 SDK 默认工具，但把 Bash 替换为 SandboxBash。
// 这是 P1 M2 的"替换执行通道"入口：worker/chat/delegate_child 三处 agent 的
// Bash 前台执行都走沙箱（Job Object/进程组 + 资源限制 + BAIZE_TASK_ID +
// 超时即杀），后台语义保留 SDK。返回列表会经 AugmentTools 的 guardPanic
// 包上守护壳（P0 蜜罐识别 + M0 注入不受影响）。
func SandboxedDefaultTools(exclude ...string) []actool.CoreTool {
	drop := append(append([]string{}, exclude...), "Bash")
	return append(defaultToolsExcept(drop...), NewSandboxBash())
}
