//go:build !windows

package agent

// P1 M2 · 沙箱前台（Unix）：进程组隔离 + 树杀。
//
// 与 SDK 的 setDetached 等价（Setpgid + 树杀），是 Unix 侧当前可交付的隔离。
// 更强约束（landlock 只读白名单 + rlimit 资源限额）属 M1，需 Linux 真机验证
// （当前 Windows 环境只能交叉编译，无法验证 landlock 运行时行为）——如实记录，
// 不夸大隔离强度。Pdeathsig（父死子杀）同理留 M1。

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

// prepare 把子进程放进独立进程组（可整组树杀），跨 darwin/linux 均可用。
func (s *sandboxProc) prepare(cmd *exec.Cmd) error {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	return nil
}

// attach 在 cmd.Start() 后调用。Unix 侧无需额外挂载（landlock/rlimit 留 M1）。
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
