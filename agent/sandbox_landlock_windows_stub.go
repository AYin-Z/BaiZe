//go:build windows

package agent

// 沙箱前台（Windows）的平台钩子与 __sandbox__ 子命令均不需要：
// Windows 的 sandboxProc.prepare（sandbox_bash_windows.go）走 Job Object 隔离，
// 不调用 platformSandboxPrepare；Windows 也永远不会以 __sandbox__ 启动进程
// （landlock 是 Linux 专用）。RunSandboxChild 仅为满足 cmd/baize main 的跨平台
// 分发签名而存在，返回非零表示"不应到达"。

// RunSandboxChild Windows 平台 stub（不应被调用）。
func RunSandboxChild(_ []string) int {
	return 1
}
