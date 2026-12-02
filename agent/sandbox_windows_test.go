//go:build windows

package agent

import (
	"bytes"
	"os/exec"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ---- P1 M2 预研：Windows Job Object 冒烟验证 ----
// 验证 x/sys/windows 的 Job Object 全链路在当前 Windows 环境真实可用：
//   CreateJobObject → SetInformationJobObject(KILL_ON_JOB_CLOSE + 资源限制) →
//   spawn → AssignProcessToJobObject → 子进程在 job 内正常执行 →
//   job 关闭时子进程被杀（kill-on-close）。
// 这是 M2（Windows Job Object 隔离）可行性的锁定实验，非交付实现。
//
// 注：Go os/exec 不暴露主线程句柄，无法用 CREATE_SUSPENDED+ResumeThread，
// 故用【运行态 spawn + 立即 Assign】；测试命令带延迟消除 Assign race。

// TestWindowsJobObjectSmoke 冒烟：job 内子进程正常执行。
func TestWindowsJobObjectSmoke(t *testing.T) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatalf("CreateJobObject: %v", err)
	}
	defer windows.CloseHandle(job)

	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
		windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY |
		windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
	info.ProcessMemoryLimit = 512 << 20
	info.BasicLimitInformation.ActiveProcessLimit = 8
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		t.Fatalf("SetInformationJobObject: %v", err)
	}

	// 延迟命令：给 Assign 留窗口（echo 极快会 race）；用 ping.exe 显式扩展名
	// 避免 git-bash 的 GNU ping/timeout 拦截（Windows System32 版本）。
	cmd := exec.Command("cmd", "/c", "ping.exe", "-n", "2", "127.0.0.1", ">nul", "&", "echo", "sandbox-ok")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_BREAKAWAY_FROM_JOB}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start: %v", err)
	}

	ph, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_INFORMATION,
		false, uint32(cmd.Process.Pid))
	if err != nil {
		cmd.Process.Kill()
		t.Fatalf("OpenProcess(%d): %v", cmd.Process.Pid, err)
	}
	defer windows.CloseHandle(ph)
	if err := windows.AssignProcessToJobObject(job, ph); err != nil {
		cmd.Process.Kill()
		t.Fatalf("AssignProcessToJobObject(%d): %v", cmd.Process.Pid, err)
	}

	if err := cmd.Wait(); err != nil {
		t.Fatalf("子进程应正常完成（job 内可执行），err=%v out=%q", err, out.String())
	}
	if got := out.String(); got != "sandbox-ok\r\n" && got != "sandbox-ok\n" {
		t.Fatalf("子进程输出=%q，应 sandbox-ok", got)
	}
	t.Logf("job 内子进程正常执行，输出 %q", out.String())
}

// TestWindowsJobObjectKillOnClose 验证 kill-on-close：job 关闭时子进程被杀。
func TestWindowsJobObjectKillOnClose(t *testing.T) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatalf("CreateJobObject: %v", err)
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		t.Fatalf("SetInformationJobObject: %v", err)
	}

	// 长命进程（ping -n 30，约 30s）
	cmd := exec.Command("cmd", "/c", "ping", "-n", "30", "127.0.0.1")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_BREAKAWAY_FROM_JOB}
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start: %v", err)
	}
	ph, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_INFORMATION,
		false, uint32(cmd.Process.Pid))
	if err != nil {
		cmd.Process.Kill()
		t.Fatalf("OpenProcess: %v", err)
	}
	if err := windows.AssignProcessToJobObject(job, ph); err != nil {
		cmd.Process.Kill()
		t.Fatalf("AssignProcessToJobObject: %v", err)
	}

	// 关闭 job → kill-on-close 应终止子进程
	windows.CloseHandle(job)
	exited := false
	for i := 0; i < 30; i++ {
		// Signal(0) 非阻塞存活探测
		if e := cmd.Process.Signal(syscall.Signal(0)); e != nil {
			exited = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	windows.CloseHandle(ph)
	_ = cmd.Process.Kill() // 兜底清理
	if !exited {
		t.Fatal("job 关闭后子进程应被 kill-on-close 终止")
	}
	t.Log("kill-on-close 生效：job 关闭 → 子进程终止")
}
