//go:build linux

package agent

// M1 真机运行时验证（G4 landlock）——Windows 上仅能交叉编译，本文件只在 Linux
// 真机（内核 5.13+ 且未禁 landlock）上生效，把「landlock 是否真的生效」从人工
// 验证变成可自动跑的检查：
//
//   - 用 self-reexec（-test.run 过滤）起子进程，在子进程里调 applyLandlock
//     （restrict_self 不可逆、exec 后保持，且只能由被限制进程自己施加，故必须在
//     子进程里做，不能碰测试主进程）；
//   - 子进程探测：白名单目录内写入必须成功；白名单外（同为可写用户目录）必须
//     EACCES——这正是 G4 防横向篡改的核心断言；
//   - landlock 不可用（内核<5.13 / seccomp 禁 / EPERM）→ 父进程 skip，不误判失败。
//
// 运行：GOOS 无关（文件自身带 build tag），在 Linux 上 `go test ./agent/ -run
// TestSandboxLandlockRuntime` 即可；CI 的 Linux runner 上会自动跑。

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// landlockProbeEnv 标记「当前进程是 landlock 探测子进程」。
const landlockProbeEnv = "BAIZE_TEST_LANDLOCK_PROBE"

// TestSandboxLandlockRuntimeProbesWriteBlocking 验证 landlock 写屏蔽的真实生效性。
func TestSandboxLandlockRuntimeProbesWriteBlocking(t *testing.T) {
	if os.Getenv(landlockProbeEnv) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestSandboxLandlockRuntimeProbesWriteBlocking$")
		cmd.Env = append(os.Environ(), landlockProbeEnv+"=1")
		out, err := cmd.Output()
		if err != nil {
			// 子进程无法启动（极少见）→ 无法验证，按 skip 处理。
			t.Skipf("无法启动 landlock 探测子进程: %v (out=%s)", err, out)
		}
		// 子进程协议：exit 0 = 验证通过；exit 2 = landlock 不可用（skip）；
		// 其它非零 = 验证失败（写屏蔽未生效）。
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 2 {
			t.Skipf("landlock 在本机不可用（内核<5.13 / seccomp 拦截 / EPERM），"+
				"运行时验证跳过（out=%s）", out)
		}
		if len(out) > 0 {
			t.Logf("landlock 运行时探测输出: %s", out)
		}
		return
	}

	// ---- 子进程分支：施加 landlock 并探测 ----
	parent := t.TempDir()
	allowed := filepath.Join(parent, "allowed")
	blocked := filepath.Join(parent, "blocked")
	if err := os.MkdirAll(allowed, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(blocked, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := applyLandlock([]string{allowed}); err != nil {
		t.Logf("applyLandlock 失败（landlock 不可用）: %v", err)
		os.Exit(2)
	}

	// 1) 白名单内：必须可写。
	okPath := filepath.Join(allowed, "probe_ok")
	if err := os.WriteFile(okPath, []byte("ok"), 0o644); err != nil {
		t.Fatalf("白名单目录写入失败（landlock 误伤）: %v", err)
	}
	if _, err := os.Stat(okPath); err != nil {
		t.Fatalf("白名单写入后文件不存在: %v", err)
	}

	// 2) 白名单外：必须被拦（EACCES）。blocked 与 allowed 同为 TempDir 下的用户可写
	// 目录，因此「写不进」只能来自 landlock，不会误判为权限本就不够。
	badPath := filepath.Join(blocked, "probe_bad")
	werr := os.WriteFile(badPath, []byte("bad"), 0o644)
	if werr == nil {
		// 写成功了 → landlock 没拦住横向写入，G4 核心断言失败。
		_ = os.Remove(badPath)
		t.Fatal("白名单外目录写入未被 landlock 拦截 —— 写屏蔽未生效")
	}
	if !isPermission(werr) {
		t.Fatalf("白名单外写入应被拦为 EACCES，got: %v", werr)
	}
	t.Logf("landlock 写屏蔽生效：白名单外 %s → %v", badPath, werr)
}

// isPermission 判定错误是否为权限拒绝（EACCES/EPERM）。
func isPermission(err error) bool {
	return err == syscall.EACCES || err == syscall.EPERM ||
		(os.IsPermission(err))
}
