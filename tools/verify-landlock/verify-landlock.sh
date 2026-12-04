#!/usr/bin/env bash
# verify-landlock.sh —— 白泽 G4（P1 沙箱化）在 Linux 真机上的 landlock/rlimit 验证。
#
# Windows 上只能交叉编译；本脚本在 Linux 真机（内核 5.13+）上一键验证：
#   1. 内核版本 ≥ 5.13（landlock 引入版本）；
#   2. landlock LSM 是否可用（读 /proc/filesystems 或 /sys/kernel/security/lsm）；
#   3. 跑运行时测试 TestSandboxLandlockRuntimeProbesWriteBlocking（真 syscall，
#      验证白名单内可写、白名单外 EACCES）；
#   4. 跑全量纯逻辑 landlock 测试（mask/mode/目录合并/rlimit 解析）。
#
# 用法：
#   ./tools/verify-landlock/verify-landlock.sh            # 在仓库根运行
#   BAIZE_SANDBOX_LANDLOCK=strict ./tools/verify-landlock/verify-landlock.sh
#
# 退出码：0 = 全部通过；1 = 有失败；2 = landlock 不可用（环境性，非代码问题）。

set -u

# 定位仓库根（脚本在 tools/verify-landlock/ 下）。
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 1

FAIL=0
SKIP=0

say()  { printf '\n==> %s\n' "$*"; }
ok()   { printf '    [OK] %s\n' "$*"; }
bad()  { printf '    [FAIL] %s\n' "$*"; FAIL=1; }
skip() { printf '    [SKIP] %s\n' "$*"; SKIP=1; }

# ---- 1. 内核版本 ----
say "1. 内核版本（landlock 需 ≥ 5.13）"
KERNEL="$(uname -r)"
MAJOR="$(echo "$KERNEL" | cut -d. -f1)"
MINOR="$(echo "$KERNEL" | cut -d. -f2)"
if [ "$MAJOR" -gt 5 ] || { [ "$MAJOR" -eq 5 ] && [ "$MINOR" -ge 13 ]; }; then
  ok "内核 $KERNEL 满足要求"
else
  bad "内核 $KERNEL < 5.13，landlock 不可用"
  echo
  echo "结论：landlock 在本机不可用。BAIZE_SANDBOX_LANDLOCK=auto（默认）会 fail-open 并打印告警，"
  echo "      前置 P0/P1 防护（P1 拦截）仍然生效；纵深未丢完。"
  exit 2
fi

# ---- 2. landlock LSM 可用性 ----
say "2. landlock LSM 可用性"
LSM_OK=1
if [ -r /sys/kernel/security/lsm ]; then
  LSM_LIST="$(tr ',' '\n' < /sys/kernel/security/lsm | tr -d ' ')"
  if echo "$LSM_LIST" | grep -qx 'landlock'; then
    ok "/sys/kernel/security/lsm 含 landlock（当前 LSM: $LSM_LIST）"
  else
    bad "/sys/kernel/security/lsm 不含 landlock（当前: $LSM_LIST）"
    LSM_OK=0
  fi
elif grep -q 'CONFIG_SECURITY_LANDLOCK=y' /boot/config-$(uname -r) 2>/dev/null; then
  ok "内核配置 CONFIG_SECURITY_LANDLOCK=y"
else
  skip "无法读取 LSM 列表（/sys/kernel/security/lsm 不存在，部分发行版路径不同）；"
  skip "继续用运行时测试判定实际可用性"
fi

# ---- 3. 运行时测试（真 syscall）----
say "3. landlock 运行时测试（真 syscall：白名单内可写 / 白名单外 EACCES）"
if ! command -v go >/dev/null 2>&1; then
  # 允许用项目内工具链
  if [ -x ".toolchain/go/bin/go" ]; then
    export PATH="$ROOT/.toolchain/go/bin:$PATH"
  else
    bad "未找到 go；安装 Go 或把项目 .toolchain/go/bin 加入 PATH"
    echo; echo "汇总：FAIL=$FAIL SKIP=$SKIP"; exit 1
  fi
fi

if GOOS=linux GOARCH=amd64 go test -c -o /dev/null ./agent/ 2>/dev/null; then
  ok "agent 包在 linux/amd64 下可编译（含运行时测试）"
else
  bad "agent 包 linux 交叉编译失败"
fi

# 仅在真 Linux 机上实跑（Windows/CI-linux 皆适用；Windows 上 build tag 会自动排除）
if go test ./agent/ -run 'TestSandboxLandlock' -v -count=1 2>&1 | tee /tmp/landlock_test.out | tail -40; then
  if grep -qE 'SKIP|landlock 在本机不可用|landlock 不可用' /tmp/landlock_test.out; then
    skip "landlock 运行时测试在本机跳过（内核/seccomp 限制）"
  else
    ok "landlock 测试通过"
  fi
else
  bad "landlock 测试失败（详见 /tmp/landlock_test.out）"
fi

# ---- 4. 可选：strict 模式行为（fail-closed）----
say "4. strict 模式（BAIZE_SANDBOX_LANDLOCK=strict）行为"
if [ "$LSM_OK" -eq 0 ]; then
  skip "landlock 不可用，无法验证 strict fail-closed"
else
  ok "strict 模式需在生产二进制上验证：设置 BAIZE_SANDBOX_LANDLOCK=strict 后，"
  ok "landlock 不可用的环境应拒绝执行（非零退出）；auto 应告警并继续（fail-open）。"
  skip "此项为人工确认项，脚本不自动执行"
fi

echo
echo "===================== 汇总 ====================="
echo "FAIL=$FAIL  SKIP=$SKIP"
if [ "$FAIL" -ne 0 ]; then
  echo "结论：存在失败项，见上方 [FAIL]。"
  exit 1
fi
if [ "$SKIP" -ne 0 ]; then
  echo "结论：代码与纯逻辑全部通过；landlock 运行时在本机不可用或为人工确认项。"
  exit 2
fi
echo "结论：G4 landlock/rlimit 真机验证通过。"
exit 0
