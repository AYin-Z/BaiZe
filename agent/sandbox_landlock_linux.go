//go:build linux

package agent

// P1 M2 · 沙箱前台（Linux 增强）：landlock 写保护 + rlimit 资源限额。
//
// G4（ArtexPot 反制落地）：
//   - landlock（Linux 5.13+）：对子进程施加"写类"文件系统约束。只 handled 写类
//     （WRITE_FILE/REMOVE_*/MAKE_*/TRUNCATE/REFER），读与执行放开——否则 bash 连
//     系统库都加载不了、/etc 都读不了。写白名单（工作目录 + /tmp + /dev/shm +
//     /var/tmp + 部署追加）之外的一切写入 → EACCES。恶意代码（git hooks /
//     pickle / ctypes）即使执行，也无法篡改 /etc、/usr、/var/www 等系统与项目
//     路径——防横向破坏（纵深防御：前置 P0/P1 拦截仍在第一道）。
//   - rlimit：CPU 时间（防死循环）、单文件大小（防写爆磁盘）、FD 数（防耗尽）。
//     NPROC/AS 默认不设：RLIMIT_NPROC 是 per-uid 语义（root 会误伤整系统进程数，
//     fork bomb 需 cgroup pids controller，属后续），RLIMIT_AS 易误伤大内存工具；
//     两者可由 BAIZE_SANDBOX_RLIMIT_NPROC/AS 显式启用。rlimit 只降 soft（不动
//     hard），避免非 root 进程 Setrlimit 提升 hard 触发 EPERM。
//   - 注入方式：self-reexec（cmd.Path 改为当前 exe，args 前置 "__sandbox__"）。
//     landlock_restrict_self 只能由被限制进程自己调用，且必须在 exec bash 之前
//     ——Go 的 exec.Cmd 无 pre-exec 回调，故用隐藏子命令在 fork+exec 之后、真正
//     syscall.Exec 之前施加（Go 里 landlock 的标准做法）。
//
// 降级策略（如实记录，不夸大隔离强度）：
//   - BAIZE_SANDBOX_LANDLOCK=auto（默认）：landlock 不可用（内核<5.13 / seccomp
//     拦截 / EPERM）→ 打印告警 + 继续 exec（fail-open 保功能；前置 P0/P1 防护
//     仍生效，纵深未丢完）。
//   - =strict：不可用 → 打印错误 + 退出非零（fail-closed，拒绝执行）。
//   - =off：跳过 landlock（仅 rlimit）。
//
// 验证状态：本实现需 Linux 真机验证（内核 5.13+ 且非 seccomp 禁 landlock）。
// 当前 Windows 环境仅能交叉编译 + 静态检查；运行时行为标注 M1。

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// ---- landlock 常量（Linux UAPI，5.13+） ----
const (
	landlockRulePathBeneath = 1

	landlockAccessFsExecute    = uint64(1 << 0)
	landlockAccessFsWriteFile  = uint64(1 << 1)
	landlockAccessFsReadFile   = uint64(1 << 2)
	landlockAccessFsReadDir    = uint64(1 << 3)
	landlockAccessFsRemoveDir  = uint64(1 << 4)
	landlockAccessFsRemoveFile = uint64(1 << 5)
	landlockAccessFsMakeChar   = uint64(1 << 6)
	landlockAccessFsMakeDir    = uint64(1 << 7)
	landlockAccessFsMakeReg    = uint64(1 << 8)
	landlockAccessFsMakeSock   = uint64(1 << 9)
	landlockAccessFsMakeFifo   = uint64(1 << 10)
	landlockAccessFsMakeBlock  = uint64(1 << 11)
	landlockAccessFsMakeSym    = uint64(1 << 12)
	landlockAccessFsRefer      = uint64(1 << 13)
	landlockAccessFsTruncate   = uint64(1 << 14)
	landlockAccessFsIoctlDev   = uint64(1 << 15) // Linux 6.10+
)

// landlockWriteMask 所有写类访问。不含 READ/EXECUTE/IOCTL_DEV——读执行放开保
// bash 正常功能，IOCTL_DEV 是 6.10+ 且控制 /dev 访问，先不 handled（保守）。
const landlockWriteMask = landlockAccessFsWriteFile |
	landlockAccessFsRemoveDir | landlockAccessFsRemoveFile |
	landlockAccessFsMakeChar | landlockAccessFsMakeDir | landlockAccessFsMakeReg |
	landlockAccessFsMakeSock | landlockAccessFsMakeFifo | landlockAccessFsMakeBlock |
	landlockAccessFsMakeSym | landlockAccessFsRefer | landlockAccessFsTruncate

// landlock syscall 号（Linux 5.13+；x86_64/arm64/riscv64 一致，白泽主流目标架构）。
const (
	sysLandlockCreateRuleset = 444
	sysLandlockAddRule       = 445
	sysLandlockRestrictSelf  = 446
)

// rlLimitNproc 手动定义 RLIMIT_NPROC=6：Go 标准库 syscall 包在 Linux 上没有该
// 常量（RLIMIT_AS/CORE/CPU/DATA/FSIZE/NOFILE/STACK 有，NPROC 只在 x/sys/unix）。
// 值为 Linux UAPI asm-generic/resource.h 固定序号（x86_64/arm64/riscv64 一致）。
// 默认不设（0），仅用户显式 BAIZE_SANDBOX_RLIMIT_NPROC>0 才触发，ABI 风险极低。
const rlLimitNproc = 6

// ---- landlock 结构体（与内核 UAPI 布局一致，无额外 padding 问题）----
type landlockRulesetAttr struct {
	handledAccessFs uint64
}

type landlockPathBeneathAttr struct {
	allowedAccess uint64
	parentFd      int32
	_             int32 // padding
}

// ---- 环境变量键 ----
const (
	envSandboxDirs     = "BAZE_SANDBOX_DIRS"
	envSandboxLandlock = "BAZE_SANDBOX_LANDLOCK"

	// envSandboxUID/GID 是「真正降 uid」的部署级开关（默认关）。
	// 设了之后，沙箱子进程在 exec bash 前把 real/effective uid+gid 降到指定值，
	// 使 agent 子进程与服务端不再同 uid——即使服务端同 uid 能读 jwt.key / transcript，
	// 降权后的 agent 也读不到（跨 uid 权限拒绝）。
	//
	// 前提与降级（如实说明，不夸大）：
	//   - 降 uid 需 CAP_SETUID（通常要求服务端以 root/CAP 运行）；权限不足时按
	//     auto 策略告警并继续（fail-open），strict 策略下 fail-closed。
	//   - 降权不可逆（子进程拿不回 root），因此必须与写白名单目录权限搭配：
	//     降权后 agent 需能在 BAZE_SANDBOX_DIRS 声明的目录里读写。
	//   - UID 与 GID 建议成对设置；只设 UID 时 GID 跟随 0（保留 primary group）。
	envSandboxUID = "BAZE_SANDBOX_UID"
	envSandboxGID = "BAZE_SANDBOX_GID"

	envRLimitCPU    = "BAZE_SANDBOX_RLIMIT_CPU"
	envRLimitFsize  = "BAZE_SANDBOX_RLIMIT_FSIZE"
	envRLimitNofile = "BAZE_SANDBOX_RLIMIT_NOFILE"
	envRLimitNproc  = "BAZE_SANDBOX_RLIMIT_NPROC"
	envRLimitAs     = "BAZE_SANDBOX_RLIMIT_AS"
)

// platformSandboxPrepare 是 sandboxProc.prepare 的 Linux 平台钩子：
//   - 设 Pdeathsig（父死子杀，linux SysProcAttr 支持）。
//   - 注入 self-reexec：cmd.Path → 当前 exe，args → [exe __sandbox__ -- <原>]，
//     并把写白名单目录与 landlock 模式塞进 cmd.Env（子进程 exec 前消费）。
//   - exe 定位失败 → 返回 nil（跳过包装，降级进程组级隔离，不 fail）。
//
// landlock/rlimit 不在 prepare 失败（它们在子进程 __sandbox__ 内才施加，失败
// 由 auto/strict 策略决定），因此本函数几乎不返回 error。
func platformSandboxPrepare(cmd *exec.Cmd) error {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL

	mode := sandboxLandlockMode()
	exe, err := os.Executable()
	if err != nil {
		return nil // 无法定位自身 → 降级进程组隔离
	}
	dirs := sandboxWritableDirs(cmd.Dir)
	cmd.Path = exe
	cmd.Args = append([]string{exe, "__sandbox__", "--"}, cmd.Args...)
	cmd.Env = append(cmd.Env,
		envSandboxDirs+"="+strings.Join(dirs, ":"),
		envSandboxLandlock+"="+mode,
	)
	return nil
}

// RunSandboxChild 是隐藏子命令 "__sandbox__" 的入口（cmd/baize main 分发）。
// 它只做：apply rlimit → apply landlock → syscall.Exec 真正目标。不碰网络/配置/
// 服务器启动。非 Linux 平台用 stub（永远不会有进程以 __sandbox__ 启动）。
func RunSandboxChild(args []string) int {
	return runSandboxChild(args)
}

// runSandboxChild 执行沙箱子进程体（见文件头注释）。
func runSandboxChild(args []string) int {
	var rest []string
	if len(args) > 0 && args[0] == "--" {
		rest = args[1:]
	} else {
		rest = args
	}
	if len(rest) == 0 {
		fmt.Fprintln(os.Stderr, "[sandbox] missing exec target")
		return 1
	}
	target := rest[0]
	mode := sandboxLandlockMode()

	if err := applyRlimits(); err != nil {
		if mode == "strict" {
			fmt.Fprintf(os.Stderr, "[sandbox] rlimit failed (strict): %v\n", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "[sandbox] rlimit degraded: %v\n", err)
	}

	if mode != "off" {
		dirs := sandboxDirsFromEnv()
		if err := applyLandlock(dirs); err != nil {
			if mode == "strict" {
				fmt.Fprintf(os.Stderr, "[sandbox] landlock failed (strict): %v\n", err)
				return 1
			}
			fmt.Fprintf(os.Stderr, "[sandbox] landlock unavailable (degraded, pid=%d): %v\n", os.Getpid(), err)
		}
	}

	// 降权必须在 exec 目标（bash）之前：exec 保留已施加的 landlock 限制，且降权
	// 不可逆（子进程拿不回 root）。因此放在 landlock 之后、exec 之前。
	if uid, gid, want := sandboxPrivDrop(); want {
		if err := dropPrivileges(uid, gid); err != nil {
			if mode == "strict" {
				fmt.Fprintf(os.Stderr, "[sandbox] privilege drop failed (strict): %v\n", err)
				return 1
			}
			fmt.Fprintf(os.Stderr, "[sandbox] privilege drop degraded (uid=%d gid=%d): %v\n", uid, gid, err)
		} else {
			fmt.Fprintf(os.Stderr, "[sandbox] privileges dropped to uid=%d gid=%d (pid=%d)\n", uid, gid, os.Getpid())
		}
	}

	if err := syscall.Exec(target, rest, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "[sandbox] exec %s: %v\n", target, err)
		return 1
	}
	return 0
}

// sandboxPrivDrop 解析降权开关：want=false 表示未启用（默认，不降权）。
// 只设 UID 时 GID 跟随 0（保留 primary group）。任一值非法 → 视为未启用。
func sandboxPrivDrop() (uid, gid int, want bool) {
	uv := strings.TrimSpace(os.Getenv(envSandboxUID))
	gv := strings.TrimSpace(os.Getenv(envSandboxGID))
	if uv == "" {
		return 0, 0, false // 未启用
	}
	u, err := strconv.Atoi(uv)
	if err != nil || u < 0 {
		return 0, 0, false
	}
	g := 0
	if gv != "" {
		g, err = strconv.Atoi(gv)
		if err != nil || g < 0 {
			return 0, 0, false
		}
	}
	return u, g, true
}

// dropPrivileges 把当前进程的 uid/gid 降到目标值。降权不可逆：拿不回原 uid。
// 需 CAP_SETUID；失败（EPERM）由调用方按 auto/strict 策略降级。
func dropPrivileges(uid, gid int) error {
	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if gid > 0 {
		if err := syscall.Setgid(gid); err != nil {
			return fmt.Errorf("setgid(%d): %w", gid, err)
		}
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("setuid(%d): %w", uid, err)
	}
	// 二次 Setuid：清掉 saved-uid，彻底无法提回（降权不可逆）。
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("setuid(irrevocable %d): %w", uid, err)
	}
	return nil
}

// sandboxLandlockMode 读取 landlock 模式：auto（默认）/strict/off。
func sandboxLandlockMode() string {
	m := strings.ToLower(strings.TrimSpace(os.Getenv(envSandboxLandlock)))
	switch m {
	case "strict", "off":
		return m
	default:
		return "auto"
	}
}

// sandboxWritableDirs 组装写白名单目录（父进程侧）：工作目录 + 系统临时目录 +
// 部署追加（BAZE_SANDBOX_WRITABLE，冒号分隔绝对路径）。去重、转绝对路径。
func sandboxWritableDirs(cwd string) []string {
	if cwd == "" {
		if wd, err := os.Getwd(); err == nil {
			cwd = wd
		}
	}
	dirs := []string{}
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		if !seen[p] {
			seen[p] = true
			dirs = append(dirs, p)
		}
	}
	add(cwd)
	add(os.TempDir())
	add("/tmp")
	add("/dev/shm")
	add("/var/tmp")
	for _, p := range strings.Split(os.Getenv("BAZE_SANDBOX_WRITABLE"), ":") {
		add(p)
	}
	return dirs
}

// sandboxDirsFromEnv 解析父进程写入的 BAIZE_SANDBOX_DIRS（子进程侧消费）。
func sandboxDirsFromEnv() []string {
	dirs := []string{}
	for _, p := range strings.Split(os.Getenv(envSandboxDirs), ":") {
		p = strings.TrimSpace(p)
		if p != "" {
			dirs = append(dirs, p)
		}
	}
	return dirs
}

// rlimitSpec 一条资源限额（解析结果，可测）。
type rlimitSpec struct {
	res  int
	val  uint64
	name string
}

// sandboxRlimitSpecs 解析资源限额（默认 + env 覆盖 + 0 关闭），纯逻辑可测。
// 默认：CPU 900s、单文件 1GiB、FD 4096；NPROC/AS 默认 0（不设）。
func sandboxRlimitSpecs() ([]rlimitSpec, error) {
	defaults := []struct {
		res int
		val uint64
		env string
	}{
		{syscall.RLIMIT_CPU, 900, envRLimitCPU},
		{syscall.RLIMIT_FSIZE, 1 << 30, envRLimitFsize},
		{syscall.RLIMIT_NOFILE, 4096, envRLimitNofile},
		{rlLimitNproc, 0, envRLimitNproc},
		{syscall.RLIMIT_AS, 0, envRLimitAs},
	}
	var specs []rlimitSpec
	for _, d := range defaults {
		v := d.val
		if s := os.Getenv(d.env); s != "" {
			n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("%s=%s: %w", d.env, s, err)
			}
			v = n
		}
		if v == 0 {
			continue // 不设
		}
		specs = append(specs, rlimitSpec{res: d.res, val: v, name: d.env})
	}
	return specs, nil
}

// applyRlimits 施加资源限额（只降 soft，不动 hard——非 root 提升 hard 会 EPERM）。
func applyRlimits() error {
	specs, err := sandboxRlimitSpecs()
	if err != nil {
		return err
	}
	for _, sp := range specs {
		var cur syscall.Rlimit
		if err := syscall.Getrlimit(sp.res, &cur); err != nil {
			return fmt.Errorf("getrlimit(%d): %w", sp.res, err)
		}
		if cur.Cur <= sp.val {
			continue // 已不高于目标 → 无需收紧
		}
		cur.Cur = sp.val // 只降 soft，Max 不动
		if err := syscall.Setrlimit(sp.res, &cur); err != nil {
			return fmt.Errorf("setrlimit(%d): %w", sp.res, err)
		}
	}
	return nil
}

// applyLandlock 创建 ruleset（handled=写类），对每个白名单目录授予写权限
// （前缀匹配：目录下所有子路径可写），然后 restrict_self（不可逆）。
// 不存在的白名单目录跳过（不 fail）；ruleset 创建失败（EOPNOTSUPP/EPERM/
// 内核<5.13）返回错误由调用方按 auto/strict 策略处理。
func applyLandlock(writable []string) error {
	fd, err := landlockCreateRuleset(landlockWriteMask, 0)
	if err != nil {
		return fmt.Errorf("landlock_create_ruleset: %w", err)
	}
	defer syscall.Close(fd)

	for _, dir := range writable {
		if st, serr := os.Stat(dir); serr != nil || !st.IsDir() {
			continue // 不存在/非目录 → 跳过
		}
		if err := landlockAddPathRule(fd, dir, landlockWriteMask); err != nil {
			return fmt.Errorf("landlock_add_rule(%s): %w", dir, err)
		}
	}
	if err := landlockRestrictSelf(fd); err != nil {
		return fmt.Errorf("landlock_restrict_self: %w", err)
	}
	return nil
}

// ---- landlock syscall 封装（标准库 syscall + unsafe，无需 x/sys）----

// landlockCreateRuleset 创建 ruleset（仅记录 handled access，未生效）。
func landlockCreateRuleset(handled uint64, flags int) (int, error) {
	attr := landlockRulesetAttr{handledAccessFs: handled}
	r1, _, errno := syscall.Syscall(sysLandlockCreateRuleset,
		uintptr(unsafe.Pointer(&attr)), uintptr(unsafe.Sizeof(attr)), uintptr(flags))
	if errno != 0 {
		return 0, errno
	}
	return int(r1), nil
}

// landlockAddPathRule 为 ruleset 添加一条路径规则（parent_fd 必须是目录 fd）。
func landlockAddPathRule(fd int, path string, allowed uint64) error {
	p, err := os.Open(path)
	if err != nil {
		return err
	}
	defer p.Close()
	attr := landlockPathBeneathAttr{allowedAccess: allowed, parentFd: int32(p.Fd())}
	_, _, errno := syscall.Syscall6(sysLandlockAddRule,
		uintptr(fd), uintptr(landlockRulePathBeneath),
		uintptr(unsafe.Pointer(&attr)), 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// landlockRestrictSelf 对当前进程施加限制（不可逆，exec 后保持）。
func landlockRestrictSelf(fd int) error {
	_, _, errno := syscall.Syscall(sysLandlockRestrictSelf, uintptr(fd), 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
