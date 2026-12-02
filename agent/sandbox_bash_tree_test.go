//go:build windows

package agent

// P1 M2 · 孙进程逃逸专项验证（Windows）。
//
// CREATE_SUSPENDED + Assign + ResumeThread 的核心价值：进程在进入 job 前不执行
// 任何代码，因此主进程 spawn 的孙进程【自动继承 job 约束】——不存在"spawn 后、
// Assign 前"的逃逸窗口（M2 预研的运行态 spawn + 立即 Assign 有 race）。
//
// 本测试：沙箱前台执行一个"spawn 长命孙进程并返回"的命令，超时即杀后，
// 验证孙进程也被 job 终止（无逃逸）。

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	actool "github.com/Autumn-27/norma/tool"
)

// TestSandboxBashChildTreeKilled 超时即杀后，job 内的孙进程也被终止（无逃逸）。
func TestSandboxBashChildTreeKilled(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "child.pid")
	// powershell 主进程 spawn 长命孙进程（ping 30s）并记录其 pid 后立即返回。
	// 主进程在 job 内（CREATE_SUSPENDED+Assign），孙进程自动继承 job。
	cmd := "$p = Start-Process ping -ArgumentList '-n','30','127.0.0.1' -PassThru -WindowStyle Hidden; " +
		"$p.Id | Out-File -Encoding ascii '" + pidFile + "'; Write-Output 'child-spawned'"
	tc := &actool.ToolContext{WorkingDir: dir}
	start := time.Now()
	res, err := runSandboxBash(context.Background(), sandboxBashIn(cmd, 2500, false), tc)
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	t.Logf("res IsError=%v text=%q 耗时=%v", res.IsError, resText(res), time.Since(start))

	b, rerr := os.ReadFile(pidFile)
	if rerr != nil {
		t.Fatalf("读 child.pid 失败: %v（主进程可能未完成，text=%q）", rerr, resText(res))
	}
	pidStr := strings.TrimSpace(string(b))
	pid, perr := strconv.Atoi(pidStr)
	if perr != nil || pid <= 0 {
		t.Fatalf("非法 pid %q: %v", pidStr, perr)
	}

	// 等待 job 杀树生效（TerminateJobObject 异步），用 OpenProcess 探测孙进程是否已死。
	alive := false
	for i := 0; i < 30; i++ {
		h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
		if e != nil {
			alive = false // 打开失败 → 进程已死
			break
		}
		_ = windows.CloseHandle(h)
		alive = true
		time.Sleep(100 * time.Millisecond)
	}
	if alive {
		t.Fatalf("孙进程 pid=%d 超时后仍存活——逃逸出 job（隔离失败）", pid)
	}
	t.Logf("孙进程 pid=%d 已被 job 终止（无逃逸窗口）", pid)
}
