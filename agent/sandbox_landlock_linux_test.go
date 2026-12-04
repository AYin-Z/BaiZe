//go:build linux

package agent

// G4 landlock/rlimit 纯逻辑测试——不触碰真实 landlock syscall / 真实 rlimit，
// 只验证解析、mask 计算、目录合并等纯函数。这些函数在 applyLandlock/
// applyRlimits 的 syscall 路径之前，因此本测试可在任意 Linux 真机跑；
// landlock 的运行时行为（restrict 生效 / 降级触发）需专门的集成验证，见文件头。
//
// 注意：本文件在 Windows 环境不参与编译（build tag linux），只能通过
// `GOOS=linux GOARCH=amd64 go test -c` 交叉编译验证语法，运行时验证在 Linux。

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestSandboxLandlockMask 验证写 mask：含全部写类、不含读/执行/ioctl。
func TestSandboxLandlockMask(t *testing.T) {
	wantWrite := []uint64{
		landlockAccessFsWriteFile, landlockAccessFsRemoveDir, landlockAccessFsRemoveFile,
		landlockAccessFsMakeChar, landlockAccessFsMakeDir, landlockAccessFsMakeReg,
		landlockAccessFsMakeSock, landlockAccessFsMakeFifo, landlockAccessFsMakeBlock,
		landlockAccessFsMakeSym, landlockAccessFsRefer, landlockAccessFsTruncate,
	}
	for _, w := range wantWrite {
		if landlockWriteMask&w == 0 {
			t.Errorf("写 mask 应包含 %#x（0x%x）", w, w)
		}
	}
	// 读/执行/ioctl 必须放开（保 bash 功能 / 不 handled 6.10+ ioctl）
	for _, n := range []uint64{landlockAccessFsReadFile, landlockAccessFsReadDir,
		landlockAccessFsExecute, landlockAccessFsIoctlDev} {
		if landlockWriteMask&n != 0 {
			t.Errorf("写 mask 不应包含 %#x（0x%x）——会误伤正常功能", n, n)
		}
	}
}

// TestSandboxLandlockMode 验证 auto/strict/off 解析。
func TestSandboxLandlockMode(t *testing.T) {
	cases := []struct {
		env  string
		want string
	}{
		{"", "auto"},     // 默认
		{"auto", "auto"}, // 显式 auto
		{"AUTO", "auto"}, // 大小写不敏感
		{"strict", "strict"},
		{"STRICT", "strict"},
		{"off", "off"},
		{"OFF", "off"},
		{"weird", "auto"}, // 未知值回退 auto
		{" ", "auto"},     // 空白回退 auto
	}
	for _, c := range cases {
		t.Setenv(envSandboxLandlock, c.env)
		if got := sandboxLandlockMode(); got != c.want {
			t.Errorf("mode(%q)=%q, want %q", c.env, got, c.want)
		}
	}
}

// TestSandboxWritableDirsMerge 验证白名单合并：cwd + 系统临时目录去重、绝对路径。
func TestSandboxWritableDirsMerge(t *testing.T) {
	t.Setenv("BAZE_SANDBOX_WRITABLE", "")
	t.Setenv("TMPDIR", "") // os.TempDir() 回落 /tmp
	cwd := t.TempDir()

	dirs := sandboxWritableDirs(cwd)
	if len(dirs) < 4 { // cwd + /tmp + /dev/shm + /var/tmp
		t.Fatalf("白名单应至少含 4 项，got %d: %v", len(dirs), dirs)
	}
	// cwd 必须是绝对路径且在列
	absCwd, _ := filepath.Abs(cwd)
	found := false
	seen := map[string]bool{}
	for _, d := range dirs {
		if d == absCwd {
			found = true
		}
		if !filepath.IsAbs(d) {
			t.Errorf("白名单路径应为绝对路径: %q", d)
		}
		if seen[d] {
			t.Errorf("白名单应去重，重复: %q", d)
		}
		seen[d] = true
	}
	if !found {
		t.Errorf("白名单应含工作目录 %q，got %v", absCwd, dirs)
	}
}

// TestSandboxWritableDirsAppend 验证 BAIZE_SANDBOX_WRITABLE 部署追加合并。
func TestSandboxWritableDirsAppend(t *testing.T) {
	t.Setenv("TMPDIR", "")
	t.Setenv("BAZE_SANDBOX_WRITABLE", "/srv/extra:/root/.cache")
	cwd := t.TempDir()
	dirs := sandboxWritableDirs(cwd)
	joined := strings.Join(dirs, ":")
	if !strings.Contains(joined, "/srv/extra") || !strings.Contains(joined, "/root/.cache") {
		t.Errorf("部署追加目录未合并，got %v", dirs)
	}
}

// TestSandboxDirsFromEnv 验证子进程解析 BAIZE_SANDBOX_DIRS（含空项跳过）。
func TestSandboxDirsFromEnv(t *testing.T) {
	t.Setenv(envSandboxDirs, "/work::/tmp") // 中间空项应跳过
	dirs := sandboxDirsFromEnv()
	if len(dirs) != 2 || dirs[0] != "/work" || dirs[1] != "/tmp" {
		t.Errorf("sandboxDirsFromEnv=%v, want [/work /tmp]", dirs)
	}
}

// TestSandboxRlimitSpecs 验证默认值、env 覆盖、0 关闭、非法报错。
func TestSandboxRlimitSpecs(t *testing.T) {
	t.Setenv(envRLimitCPU, "")
	t.Setenv(envRLimitFsize, "")
	t.Setenv(envRLimitNofile, "")
	t.Setenv(envRLimitNproc, "")
	t.Setenv(envRLimitAs, "")

	specs, err := sandboxRlimitSpecs()
	if err != nil {
		t.Fatalf("默认解析出错: %v", err)
	}
	// 默认开 CPU/FSIZE/NOFILE 三项（NPROC/AS=0 跳过）
	if len(specs) != 3 {
		t.Fatalf("默认应 3 项，got %d: %+v", len(specs), specs)
	}
	byRes := map[int]uint64{}
	for _, s := range specs {
		byRes[s.res] = s.val
	}
	if byRes[syscall.RLIMIT_CPU] != 900 {
		t.Errorf("RLIMIT_CPU 默认应 900，got %d", byRes[syscall.RLIMIT_CPU])
	}
	if byRes[syscall.RLIMIT_FSIZE] != 1<<30 {
		t.Errorf("RLIMIT_FSIZE 默认应 1GiB，got %d", byRes[syscall.RLIMIT_FSIZE])
	}
	if byRes[syscall.RLIMIT_NOFILE] != 4096 {
		t.Errorf("RLIMIT_NOFILE 默认应 4096，got %d", byRes[syscall.RLIMIT_NOFILE])
	}

	// env 覆盖 CPU=100
	t.Setenv(envRLimitCPU, "100")
	specs, err = sandboxRlimitSpecs()
	if err != nil {
		t.Fatalf("覆盖解析出错: %v", err)
	}
	for _, s := range specs {
		if s.res == syscall.RLIMIT_CPU && s.val != 100 {
			t.Errorf("RLIMIT_CPU 覆盖应 100，got %d", s.val)
		}
	}

	// 0 关闭 NOFILE
	t.Setenv(envRLimitNofile, "0")
	specs, err = sandboxRlimitSpecs()
	if err != nil {
		t.Fatalf("关闭解析出错: %v", err)
	}
	for _, s := range specs {
		if s.res == syscall.RLIMIT_NOFILE {
			t.Errorf("NOFILE 设 0 应被跳过，got %+v", specs)
		}
	}

	// 非法值报错
	t.Setenv(envRLimitCPU, "abc")
	if _, err := sandboxRlimitSpecs(); err == nil {
		t.Error("非法 RLIMIT_CPU 应报错")
	}
}

// TestSandboxPrivDropParse 验证降权开关解析：默认关、UID 单独、UID+GID、非法值。
func TestSandboxPrivDropParse(t *testing.T) {
	t.Setenv(envSandboxUID, "")
	t.Setenv(envSandboxGID, "")
	if _, _, want := sandboxPrivDrop(); want {
		t.Fatal("未设置时应为未启用（默认不降权）")
	}

	t.Setenv(envSandboxUID, "1234")
	t.Setenv(envSandboxGID, "")
	if u, g, want := sandboxPrivDrop(); !want || u != 1234 || g != 0 {
		t.Errorf("只设 UID=1234 应 uid=1234 gid=0 want=true，got %d %d %v", u, g, want)
	}

	t.Setenv(envSandboxUID, " 1234 ")
	t.Setenv(envSandboxGID, " 5678 ")
	if u, g, want := sandboxPrivDrop(); !want || u != 1234 || g != 5678 {
		t.Errorf("UID+GID 应 trim 后生效，got %d %d %v", u, g, want)
	}

	// 非法值 → 视为未启用（不降权、不 panic）
	for _, bad := range []string{"abc", "-1", "1.5", "0x10"} {
		t.Setenv(envSandboxUID, bad)
		if _, _, want := sandboxPrivDrop(); want {
			t.Errorf("非法 UID=%q 应视为未启用", bad)
		}
	}
	t.Setenv(envSandboxUID, "1234")
	t.Setenv(envSandboxGID, "nope")
	if _, _, want := sandboxPrivDrop(); want {
		t.Error("非法 GID 应视为未启用")
	}

	// uid=0 是合法的显式值（root），应启用
	t.Setenv(envSandboxUID, "0")
	t.Setenv(envSandboxGID, "0")
	if u, g, want := sandboxPrivDrop(); !want || u != 0 || g != 0 {
		t.Errorf("UID=0 应启用（显式 root），got %d %d %v", u, g, want)
	}
}
