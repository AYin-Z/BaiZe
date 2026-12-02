//go:build windows

package agent

// P1 M2 · 沙箱前台（Windows）：Job Object 隔离。
//
// 与 SDK 的 setDetached（仅 CREATE_NEW_PROCESS_GROUP + treeKill）不同，这里用
// Windows Job Object 真正约束整棵进程树：
//   - CREATE_SUSPENDED 创建进程 → Assign 进 job → ResumeThread 主线程。
//     进程在进入 job 前【不执行任何代码】，因此无"spawn 后、Assign 前"的
//     逃逸窗口（比 M2 预研的"运行态 spawn + 立即 Assign"严格）。
//   - KILL_ON_JOB_CLOSE：job 句柄关闭即杀残留（防泄漏）。
//   - 进程内存 512MiB / 活动进程 32 / 单进程 CPU 时间 10min：资源限额。
//   - 超时/失败：TerminateJobObject 杀整树（比 taskkill 更可靠）。

import (
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	sandboxCreateNewProcessGroup = 0x00000200 // CREATE_NEW_PROCESS_GROUP
	sandboxCreateSuspended       = 0x00000004 // CREATE_SUSPENDED
)

// sandboxProc 封装一次沙箱化前台进程的 Job Object 隔离句柄。
type sandboxProc struct {
	job windows.Handle
}

// newSandboxProc 创建隔离器（job 句柄在 attach 时创建）。
func newSandboxProc() *sandboxProc { return &sandboxProc{} }

// prepare 设置进程创建标志：挂起创建 + 新进程组，给 attach 留出"先入 job 再执行"窗口。
func (s *sandboxProc) prepare(cmd *exec.Cmd) error {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= sandboxCreateNewProcessGroup | sandboxCreateSuspended
	return nil
}

// attach 在 cmd.Start() 后调用：进程已创建但【挂起】。建 job → 设限制 →
// 进程 Assign 入 job → ResumeThread 主线程，进程才开始执行（无逃逸窗口）。
func (s *sandboxProc) attach(cmd *exec.Cmd) error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	s.job = job

	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
		windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY |
		windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
		windows.JOB_OBJECT_LIMIT_PROCESS_TIME
	info.ProcessMemoryLimit = 512 << 20 // 512 MiB 进程内存上限
	info.BasicLimitInformation.ActiveProcessLimit = 32
	info.BasicLimitInformation.PerProcessUserTimeLimit = 6_000_000_000 // 10min（100ns 单位）
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return err
	}

	ph, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_INFORMATION|windows.SYNCHRONIZE,
		false, uint32(cmd.Process.Pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ph)
	if err := windows.AssignProcessToJobObject(job, ph); err != nil {
		return err
	}
	return resumeMainThread(uint32(cmd.Process.Pid))
}

// kill 终止整棵进程树（job 内全部）。job 未建（attach 前失败）时降级 taskkill。
func (s *sandboxProc) kill() {
	if s.job != 0 {
		_ = windows.TerminateJobObject(s.job, 1)
		return
	}
}

// release 关闭 job 句柄；KILL_ON_JOB_CLOSE 使任何残留进程被终止（防泄漏）。
func (s *sandboxProc) release() {
	if s.job != 0 {
		_ = windows.CloseHandle(s.job)
		s.job = 0
	}
}

// resumeMainThread 恢复进程的主线程（CREATE_SUSPENDED 进程唯一线程，进程刚创建
// 尚无其他线程，枚举到第一个属于该 pid 的线程即为主线程）。
func resumeMainThread(pid uint32) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap)
	var te windows.ThreadEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	if err := windows.Thread32First(snap, &te); err != nil {
		return err
	}
	for {
		if te.OwnerProcessID == pid {
			h, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, te.ThreadID)
			if err != nil {
				return err
			}
			_, e := windows.ResumeThread(h)
			_ = windows.CloseHandle(h)
			return e
		}
		if err := windows.Thread32Next(snap, &te); err != nil {
			return err
		}
	}
}
