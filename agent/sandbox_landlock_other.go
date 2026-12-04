//go:build !linux && !windows

package agent

// 沙箱前台（非 Linux Unix：darwin/bsd）平台钩子——no-op。
//
// landlock 是 Linux 专用（5.13+），darwin/bsd 无等价物；rlimit 资源限额本可通用，
// 但白泽的沙箱资源约束当前以 Windows Job Object / Linux landlock+rlimit 为核心，
// darwin/bsd 保持进程组级隔离（Setpgid + 树杀），与既有 M2 强度一致、不夸大。
// 若需 darwin 资源限额，后续可复用 sandbox_landlock_linux.go 的 rlimit 逻辑
// （syscall.Rlimit 跨 darwin/linux 通用），标注需 darwin 真机验证。

import "os/exec"

// platformSandboxPrepare 非 Linux Unix 侧无额外隔离（no-op）。
func platformSandboxPrepare(_ *exec.Cmd) error { return nil }

// RunSandboxChild 非 Linux 平台永远不会以 __sandbox__ 启动（只有 Linux 的
// platformSandboxPrepare 注入该子命令）。返回非零表示"不应到达"。
func RunSandboxChild(_ []string) int {
	return 1
}
