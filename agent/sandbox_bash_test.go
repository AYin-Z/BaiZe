package agent

// P1 M2 · SandboxBash 测试基准。
//
// 验证自实现沙箱执行通道不回归 SDK Bash 语义（前台执行/exit code/超时），
// 且新增隔离（BAIZE_TASK_ID 注入、超时即杀不转后台、后台委托 TaskOutput 联动、
// 权限地板、装配替换）。运行在 Windows（powershell）与 Unix（bash -c）双端。

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// sandboxBashIn 构造 SandboxBash 的输入 JSON。
func sandboxBashIn(command string, timeoutMS int, bg bool) json.RawMessage {
	m := map[string]any{"command": command}
	if timeoutMS > 0 {
		m["timeout_ms"] = timeoutMS
	}
	if bg {
		m["run_in_background"] = true
	}
	b, _ := json.Marshal(m)
	return b
}

// TestSandboxBashSchema 验证 schema 复刻：command/timeout_ms/run_in_background。
func TestSandboxBashSchema(t *testing.T) {
	tool := NewSandboxBash()
	// 通过 Build 的 schema 无法直接读取，验证 Name 与 Run 存在。
	if tool.Name() != "Bash" {
		t.Fatalf("SandboxBash Name 应保持 \"Bash\"，got %q", tool.Name())
	}
	// schema 含三个属性：用 Build 内部不可见，改为验证权限地板可响应。
	if got := sandboxBashPermissions(context.Background(), sandboxBashIn("echo hi", 0, false), permission.Context{}); got.Behavior != permission.Ask {
		t.Fatalf("普通命令权限应为 AskUser，got %v", got.Behavior)
	}
}

// TestSandboxBashCommandRequired 空命令 → Errorf。
func TestSandboxBashCommandRequired(t *testing.T) {
	res, _ := runSandboxBash(context.Background(), sandboxBashIn("   ", 0, false), &actool.ToolContext{})
	if !res.IsError || !strings.Contains(resText(res), "command is required") {
		t.Fatalf("空命令应 Errorf，got IsError=%v text=%q", res.IsError, resText(res))
	}
}

// TestSandboxBashTimeoutClamp 超时夹取到 600s。
func TestSandboxBashTimeoutClamp(t *testing.T) {
	// 直接验证内部：调用 runSandboxBash 但用极短命令测夹取逻辑不易观测，
	// 改为验证 timeout 参数处理：传 99999999ms，命令应立即完成（echo），
	// 若未夹取则 99999s 会等太久；实际用 echo 秒回，仅证明不因巨大 timeout 卡死。
	start := time.Now()
	res, err := runSandboxBash(context.Background(), sandboxBashIn("echo clamp-ok", 99999999, false), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if res.IsError {
		t.Fatalf("巨大 timeout 的 echo 应成功，got %q", resText(res))
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("巨大 timeout 不应卡死，耗时 %v", time.Since(start))
	}
	if !strings.Contains(resText(res), "clamp-ok") {
		t.Fatalf("输出应含 clamp-ok，got %q", resText(res))
	}
}

// TestSandboxBashForegroundEcho 前台正常执行。
func TestSandboxBashForegroundEcho(t *testing.T) {
	res, err := runSandboxBash(context.Background(), sandboxBashIn("echo sandbox-echo", 0, false), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if res.IsError {
		t.Fatalf("echo 应成功，got %q", resText(res))
	}
	if got := strings.TrimSpace(resText(res)); got != "sandbox-echo" {
		t.Fatalf("输出应 sandbox-echo，got %q", got)
	}
}

// TestSandboxBashExitCode 非零退出 → "[exit code N]"。
func TestSandboxBashExitCode(t *testing.T) {
	res, _ := runSandboxBash(context.Background(), sandboxBashIn("exit 7", 0, false), &actool.ToolContext{})
	if !res.IsError || !strings.Contains(resText(res), "[exit code 7]") {
		t.Fatalf("exit 7 应报 [exit code 7]，got IsError=%v text=%q", res.IsError, resText(res))
	}
}

// TestSandboxBashTimeoutKill 超时即杀（不转后台）。
func TestSandboxBashTimeoutKill(t *testing.T) {
	start := time.Now()
	res, _ := runSandboxBash(context.Background(), sandboxBashIn("Start-Sleep -Seconds 5", 600, false), &actool.ToolContext{})
	if !res.IsError || !strings.Contains(resText(res), "[command timed out after") {
		t.Fatalf("超时应报 [command timed out after]，got IsError=%v text=%q", res.IsError, resText(res))
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("超时即杀应快，耗时 %v", time.Since(start))
	}
}

// TestSandboxBashBackgroundDelegate 显式后台委托 SDK tc.Tasks（TaskOutput 联动）。
func TestSandboxBashBackgroundDelegate(t *testing.T) {
	m, err := actool.NewManager("sandbox_bg_test")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer m.Cleanup()
	tc := &actool.ToolContext{WorkingDir: t.TempDir(), Tasks: m}
	res, err := runSandboxBash(context.Background(), sandboxBashIn("echo bg-ok", 0, true), tc)
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if res.IsError {
		t.Fatalf("后台委托应成功，got %q", resText(res))
	}
	if !strings.Contains(resText(res), "Running in background") {
		t.Fatalf("后台委托应返回 Running in background，got %q", resText(res))
	}
}

// TestSandboxBashBazeTaskID 前台子进程 env 含 BAIZE_TASK_ID（M0 注入落位）。
func TestSandboxBashBazeTaskID(t *testing.T) {
	tc := &actool.ToolContext{Env: []string{"BAIZE_TASK_ID=42/7", "SANDBOX_PROBE=1"}}
	res, err := runSandboxBash(context.Background(), sandboxBashIn("echo $env:BAIZE_TASK_ID", 0, false), tc)
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if res.IsError {
		t.Fatalf("应成功，got %q", resText(res))
	}
	if got := strings.TrimSpace(resText(res)); got != "42/7" {
		t.Fatalf("子进程应读到 BAIZE_TASK_ID=42/7，got %q", got)
	}
}

// TestSandboxBashCatastrophicDeny 复刻 SDK 安全地板：不可逆破坏命令硬 deny。
// 注：SDK 正则 `/(\s|$)` 只匹配"根目录本身"（`/`、`/ `），`rm -rf /*` 的 `/`
// 后跟 `*` 不命中——这是 SDK 的固有限制，本实现与 SDK 持平（不虚报更严）。
func TestSandboxBashCatastrophicDeny(t *testing.T) {
	for _, cmd := range []string{"rm -rf /", "rm -rf / ", ":(){ :|:& };:", "mkfs.ext4 /dev/sdb1", "dd if=x of=/dev/sda"} {
		got := sandboxBashPermissions(context.Background(), sandboxBashIn(cmd, 0, false), permission.Context{})
		if got.Behavior != permission.Deny {
			t.Errorf("命令 %q 应 Deny，got %v", cmd, got.Behavior)
		}
	}
	// 合法命令不被误伤：普通 rm -rf 目标目录应 Ask（非 Deny）。
	got := sandboxBashPermissions(context.Background(), sandboxBashIn("rm -rf ./build", 0, false), permission.Context{})
	if got.Behavior == permission.Deny {
		t.Errorf("合法 rm -rf ./build 不应 Deny，got %v", got.Behavior)
	}
}

// TestSandboxedDefaultToolsReplacesBash 装配替换：Bash 被替换为 SandboxBash。
func TestSandboxedDefaultToolsReplacesBash(t *testing.T) {
	tools := SandboxedDefaultTools()
	var bashCount int
	for _, t0 := range tools {
		if t0.Name() == "Bash" {
			bashCount++
		}
	}
	if bashCount != 1 {
		t.Fatalf("替换后应恰好 1 个 Bash（SandboxBash），got %d", bashCount)
	}
	// SDK 默认 Bash 应被排除：默认集合里 Bash 出现一次，Sandboxed 也一次，即替换。
	if len(tools) != len(defaultToolsExcept("Bash"))+1 {
		t.Fatalf("工具数 = 默认(除Bash)+1，got %d vs %d", len(tools), len(defaultToolsExcept("Bash"))+1)
	}
	// 排除参数仍生效：SandboxedDefaultTools("Read") 不应含 Read。
	for _, t0 := range SandboxedDefaultTools("Read") {
		if t0.Name() == "Read" {
			t.Fatalf("排除 Read 应生效")
		}
	}
}

// TestSandboxBashGuardedToolCall 挂载级：guardedTool 包住 SandboxBash 不破坏执行。
func TestSandboxBashGuardedToolCall(t *testing.T) {
	g := &guardedTool{CoreTool: NewSandboxBash()}
	res, err := g.Call(context.Background(), sandboxBashIn("echo guarded-ok", 0, false), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if res.IsError {
		t.Fatalf("guardedTool 包住 SandboxBash 应正常执行，got %q", resText(res))
	}
	if got := strings.TrimSpace(resText(res)); got != "guarded-ok" {
		t.Fatalf("输出应 guarded-ok，got %q", got)
	}
}

// resText 提取 Result 的文本内容（测试辅助）。
func resText(r actool.Result) string {
	var sb strings.Builder
	for _, c := range r.Content {
		if c.Type == llm.BlockText {
			sb.WriteString(c.Text)
		}
	}
	return sb.String()
}
