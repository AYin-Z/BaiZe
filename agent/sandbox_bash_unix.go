//go:build !windows

package agent

// P1 M2 · 沙箱前台（Unix）：进程组隔离 + 树杀 + 平台隔离钩子。
//
// 与 SDK 的 setDetached 等价（Setpgid + 树杀），是 Unix 侧通用隔离。
// 平台增强由 platformSandboxPrepare 提供：
//   - Linux：Pdeathsig（父死子杀）+ landlock 写白名单 + rlimit 资源限额
//     （见 sandbox_landlock_linux.go，G4 落地；运行时行为需 Linux 真机验证）。
//   - 其他 Unix（darwin/bsd）：no-op（保持进程组级隔离，见 sandbox_landlock_other.go）。

import (
	"os/exec"
	"syscall"
)

// sandboxProc 封装一次沙箱化前台进程的隔离状态（Unix：进程组）。
type sandboxProc struct {
	pid int
}

// newSandboxProc 创建隔离器。
func newSandboxProc() *sandboxProc { return &sandboxProc{} }

// prepare 把子进程放进独立进程组（可整组树杀），并调用平台钩子做额外隔离：
// Linux 注入 Pdeathsig + landlock/rlimit self-reexec 包装；其他 Unix no-op。
func (s *sandboxProc) prepare(cmd *exec.Cmd) error {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	return platformSandboxPrepare(cmd)
}

// attach 在 cmd.Start() 后调用。Unix 侧无需额外挂载（landlock/rlimit 由 prepare
// 的 self-reexec 在子进程 exec 前施加）。
func (s *sandboxProc) attach(cmd *exec.Cmd) error {
	s.pid = cmd.Process.Pid
	return nil
}

// kill 终止整个进程组（树杀），降级单进程 kill。
func (s *sandboxProc) kill() {
	if s.pid > 0 {
		if err := syscall.Kill(-s.pid, syscall.SIGKILL); err != nil {
			_ = syscall.Kill(s.pid, syscall.SIGKILL)
		}
	}
}

// release 释放隔离器（Unix 无句柄需要释放）。
func (s *sandboxProc) release() { s.pid = 0 }
