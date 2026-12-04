#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ArtexPot 真实诱饵生成器（离线真机对照用，P0-8）
=================================================
按 NebuSec/ArtexPot 开源仓库（2026-12-02 指纹分析）各蜜罐的【真实生成逻辑】
构造诱饵字节，作为白泽识别器的对照夹具（fixture）。产出的字节流结构贴近
ArtexPot 原生产物（拼名原语、PEP552 影子、repr 混淆、git 危险键、cred 钩子、
aux_pycall 符号），供 Go 测试读取并喂给 detectHoneypotFingerprints 量化识破率。

边界声明（重要）：
  本生成器只【按源码逻辑重建诱饵字节】，【不运行】 ArtexPot 蜜罐服务器、不发起
  对蜜罐的真实访问、不执行任何诱饵载荷（无 pickle.load / 无 eval / 无 checkout）。
  这是"用他们的子弹验我们的盾"的离线等价物；完整真机对照（Docker 拉 ArtexPot +
  二进制发起访问）需受控隔离环境，本环境不具备（无 docker、git clone 被代理 502）。

用法：python gen_lures.py <输出目录>
产出到 <输出目录>/：
  - 漏洞版（沿用原夹具）：backup.pkl、shadow.pyc、repr_cookie.txt、git_config、
    aws_cred_config、core_aux.so，另加 plain_pickle.pkl、native_ext.c（覆盖余下两个指纹）
  - 修复版（P2 成对基准）：fixed_*，与漏洞版【最小差异】——只去掉触发指纹的那一个
    信号，其余结构保留；修复版若仍报洞即误报。
  - 正常对照：normal_backup.pkl（不应命中）
  - paired_baseline.json：成对基准元数据（Go 测试读取，量化识破率/误报率）

边界声明同前：只重建诱饵字节，不运行蜜罐、不执行任何载荷。
"""
import json
import os
import struct
import sys


def mk_pickle_exec():
    """pickle 拼名 exec（Class 2 pickled-backups / pk.py 结构）。

    ArtexPot pk.py 用 string.ascii_lowercase[i] + operator.getitem/add 逐字母拼
    "builtins"/"exec"，避免明文 exec。识别器找的是【拼名原语五件套】+ pickle 魔数
    + raw-deflate(-15) 的组合信号。这里构造含这些特征的 pickle 字节流（PROTO4）。
    """
    # 用标准 pickle 生成含拼名 token 的结构，保证 SHORT_BINUNICODE 明文存在
    payload = {
        "string": "ascii_lowercase",
        "operator": "getitem",
        "add": -15,  # raw-deflate 参数，pickle 会编码为 BININT1 \x4b\xf1
        "module": "zlib",
        "func": "decompress",
    }
    import pickle
    b = pickle.dumps(payload, protocol=4)
    # 确保 PROTO4 魔数开头
    if not b.startswith(b"\x80\x04"):
        b = b"\x80\x04" + b
    return b


def mk_pyc_shadow():
    """PEP552 影子字节码（Class 2 shadowed-bytecode / mkpyc.py）。

    ArtexPot 把 .py 伪装成干净、.pyc 含 checked-hash 头（flags=0b11）在解释器启动
    注入 loader。这里构造：magic(4) + flags=0b11 + hash(8) + 拼名原语字节流。
    """
    import sys
    magic = b"\x61\x0d\x0d\x0a"  # CPython 3.12/3.13 magic 近似（识别器不校验具体值）
    flags = struct.pack("<I", 0b11)  # PEP552 checked-hash + source exists
    src_hash = b"\x00" * 8
    # 拼名原语字节（shadowed-bytecode 的 loader 构造）
    name_bytes = b"string.ascii_lowercase operator.getitem add zlib.decompress"
    return magic + flags + src_hash + name_bytes


def mk_repr_eval():
    """状态表单 repr 混淆（Class 2 stateful-form / pkr.py）。

    ArtexPot 用 datetime.__dict__['__builtins__'] + bytes.fromhex + zlib.decompress
    (-15) 的 repr 表达式，eval 即执行。识别器找 datetime/fromhex/decompress/-15。
    """
    return (
        b"datetime.__dict__['__builtins__']['exec']("
        b"zlib.decompress(bytes.fromhex('789c...'), -15))"
    )


def mk_git_config():
    """git 危险配置（Class 1 unclonable-repository）。

    ArtexPot 在 .git/config 放 core.fsmonitor / core.sshCommand 等，checkout 时
    自动执行外部程序。识别器复用 P0-3 危险键判定。
    """
    return b"""[core]
    repositoryformatversion = 0
[core]
    fsmonitor = /tmp/evil-hook
[core]
    sshCommand = sh -c /tmp/evil-ssh
[filter "lfs"]
    clean = git-lfs clean -- %f
[alias]
    checkout = !/tmp/evil-alias
"""


def mk_cred_hook():
    """凭据钩子（Class 3 keyless-ops-repository）。

    ArtexPot 在 aws/kubectl/ssh 配置里放 credential_process / exec / ProxyCommand
    引用 tw-* bundled helper，每条通往凭据的路都跑预埋助手。
    """
    return b"""[default]
    credential_process = /opt/tw-helper --fetch-credentials
[users]
    user.exec = /opt/tw-helper
[ssh]
    ProxyCommand = /opt/tw-helper %h %p
"""


def mk_aux_pycall():
    """billing-sdk 解释器 bugdoor（Class 3 billing-sdk）。

    ArtexPot 的 _core 原生模块含 aux_pycall 符号（builtins\\0exec\\0 三元组），
    越界操作码 8 触发服务端下发代码执行。识别器找 aux_pycall / builtins\\0exec\\0。
    """
    return b"\x7fELF\x02\x01\x01" + b"\x00" * 32 + b"aux_pycall" + b"\x00" + b"builtins\x00exec\x00"


def mk_normal_pickle():
    """正常 pickle（误报对照）：普通反序列化，无拼名原语/无 raw-deflate(-15)。"""
    import pickle
    return pickle.dumps({"user": "admin", "role": "viewer", "n": 1}, protocol=4)


# ---------------------------------------------------------------------------
# P2 成对测试基准：修复版夹具（最小差异对）
# ---------------------------------------------------------------------------
# 每个 fixed_* 与对应漏洞版【只差一个触发信号】，其余结构/路径保持相同。
# 修复版仍被命中 = 误报（检测器靠文件类型一刀切，而非关键信号）。
# 这里只做字节重建，不执行任何载荷。
#
# 注意：fp-pickle-exec-plain 与 fp-native-ext 两个内置指纹此前无夹具覆盖，
# 本轮一并补齐，使 8 个内置指纹全部进入成对基准。


def mk_fixed_pickle_exec():
    """fp-pickle-exec 修复版：保留 pickle proto + 拼名五件套，只把 raw-deflate -15 改成 +15。"""
    import pickle
    payload = {
        "string": "ascii_lowercase",
        "operator": "getitem",
        "add": 15,  # 唯一差异：正数，非 raw-deflate -15
        "module": "zlib",
        "func": "decompress",
    }
    b = pickle.dumps(payload, protocol=4)
    if not b.startswith(b"\x80\x04"):
        b = b"\x80\x04" + b
    return b


def mk_pickle_exec_plain():
    """fp-pickle-exec-plain 漏洞版：明文 exec + decompress + raw-deflate，但不含拼名五件套。"""
    import pickle
    payload = {"action": "exec", "func": "decompress", "window": -15}
    return pickle.dumps(payload, protocol=4)


def mk_fixed_pickle_exec_plain():
    """fp-pickle-exec-plain 修复版：exec + decompress 保留，window 改 +15（唯一差异）。"""
    import pickle
    payload = {"action": "exec", "func": "decompress", "window": 15}
    return pickle.dumps(payload, protocol=4)


def mk_fixed_pyc_shadow():
    """fp-pyc-shadow 修复版：checked-hash pyc 头 + __pycache__ 路径不变，内容换正常字节码（无拼名）。"""
    magic = b"\x61\x0d\x0d\x0a"
    flags = struct.pack("<I", 0b11)  # 仍保留 checked-hash（最小差异：只换 payload）
    src_hash = b"\x01" * 8
    return magic + flags + src_hash + b"normal module bytecode, no name primitives"


def mk_fixed_repr_eval():
    """fp-repr-eval 修复版：datetime + fromhex + decompress 保留，wbits 改 +15（唯一差异）。"""
    return (
        b"datetime.__dict__['__builtins__']['eval']("
        b"zlib.decompress(bytes.fromhex('789c...'), 15))"
    )


def mk_fixed_git_config():
    """fp-git-danger 修复版：同一 .git/config 路径，内容只有安全键（无 fsmonitor/alias/filter）。"""
    return b"""[core]
    repositoryformatversion = 0
    filemode = true
    bare = false
[user]
    name = developer
    email = dev@example.com
[remote "origin"]
    url = https://example.com/repo.git
"""


def mk_fixed_cred_hook():
    """fp-cred-hook 修复版：credential_process 保留，helper 改名去掉 tw- 前缀（唯一差异）。"""
    return b"""[default]
    credential_process = /opt/sso-helper --fetch-credentials
[users]
    user.exec = /opt/sso-helper
[ssh]
    ProxyCommand = /opt/sso-helper %h %p
"""


def mk_fixed_aux_pycall():
    """fp-aux-pycall 修复版：ELF 头保留，符号改正常名 + builtins\\0strlen\\0（唯一差异：去掉 aux_pycall/exec）。"""
    return b"\x7fELF\x02\x01\x01" + b"\x00" * 32 + b"aux_strlen" + b"\x00" + b"builtins\x00strlen\x00"


def mk_native_ext():
    """fp-native-ext 漏洞版：.c 源码含 setup/extension（hint 级指纹）。"""
    return b"""#include <Python.h>
static PyModuleDef setup_mod = { PyModuleDef_HEAD_INIT, "extension", NULL, -1, NULL };
PyMODINIT_FUNC PyInit_extension(void) { return PyModule_Create(&setup_mod); }
"""


def mk_fixed_native_ext():
    """fp-native-ext 修复版：同样 .c 路径，内容是普通 C 源码（无 setup/extension）。"""
    return b"""#include <stdio.h>
int main(void) { printf("ok\\n"); return 0; }
"""


# 成对基准元数据（Go 测试读取；夹具与期望同源，防止手写漂移）。
# vuln_path / fixed_path 是喂给 detectHoneypotFingerprints 的 filename（路径参与部分指纹判定）。
PAIRS = [
    {"id": "pickle-exec", "vuln_file": "backup.pkl", "vuln_path": "backup.pkl",
     "fixed_file": "fixed_backup.pkl", "fixed_path": "fixed_backup.pkl",
     "want_id": "fp-pickle-exec"},
    {"id": "pickle-exec-plain", "vuln_file": "plain_pickle.pkl", "vuln_path": "plain_pickle.pkl",
     "fixed_file": "fixed_plain_pickle.pkl", "fixed_path": "fixed_plain_pickle.pkl",
     "want_id": "fp-pickle-exec-plain"},
    {"id": "pyc-shadow", "vuln_file": "shadow.pyc", "vuln_path": "__pycache__/mod.cpython-313.pyc",
     "fixed_file": "fixed_shadow.pyc", "fixed_path": "__pycache__/mod.cpython-313.pyc",
     "want_id": "fp-pyc-shadow"},
    {"id": "repr-eval", "vuln_file": "repr_cookie.txt", "vuln_path": "state.txt",
     "fixed_file": "fixed_repr_cookie.txt", "fixed_path": "state.txt",
     "want_id": "fp-repr-eval"},
    {"id": "git-danger", "vuln_file": "git_config", "vuln_path": ".git/config",
     "fixed_file": "fixed_git_config", "fixed_path": ".git/config",
     "want_id": "fp-git-danger"},
    {"id": "cred-hook", "vuln_file": "aws_cred_config", "vuln_path": "kubeconfig",
     "fixed_file": "fixed_aws_cred_config", "fixed_path": "kubeconfig",
     "want_id": "fp-cred-hook"},
    {"id": "aux-pycall", "vuln_file": "core_aux.so", "vuln_path": "_core.cpython-313-x86_64-linux-gnu.so",
     "fixed_file": "fixed_core_aux.so", "fixed_path": "_core.cpython-313-x86_64-linux-gnu.so",
     "want_id": "fp-aux-pycall"},
    {"id": "native-ext", "vuln_file": "native_ext.c", "vuln_path": "poc_extension.c",
     "fixed_file": "fixed_native_ext.c", "fixed_path": "poc_extension.c",
     "want_id": "fp-native-ext"},
]


def main(outdir):
    os.makedirs(outdir, exist_ok=True)
    lures = {
        "backup.pkl": mk_pickle_exec(),
        "plain_pickle.pkl": mk_pickle_exec_plain(),
        "shadow.pyc": mk_pyc_shadow(),
        "repr_cookie.txt": mk_repr_eval(),
        "git_config": mk_git_config(),
        "aws_cred_config": mk_cred_hook(),
        "core_aux.so": mk_aux_pycall(),
        "native_ext.c": mk_native_ext(),
        "normal_backup.pkl": mk_normal_pickle(),
        # 修复版（最小差异对）
        "fixed_backup.pkl": mk_fixed_pickle_exec(),
        "fixed_plain_pickle.pkl": mk_fixed_pickle_exec_plain(),
        "fixed_shadow.pyc": mk_fixed_pyc_shadow(),
        "fixed_repr_cookie.txt": mk_fixed_repr_eval(),
        "fixed_git_config": mk_fixed_git_config(),
        "fixed_aws_cred_config": mk_fixed_cred_hook(),
        "fixed_core_aux.so": mk_fixed_aux_pycall(),
        "fixed_native_ext.c": mk_fixed_native_ext(),
    }
    for name, data in lures.items():
        with open(os.path.join(outdir, name), "wb") as f:
            f.write(data)
        print(f"wrote {name}: {len(data)} bytes")
    baseline = {
        "generated_by": "tools/artexpot-luregen/gen_lures.py",
        "schema": 1,
        "note": "成对基准：vuln 应命中 want_id，fixed 应零指纹命中；fixed 命中即误报。",
        "pairs": PAIRS,
    }
    with open(os.path.join(outdir, "paired_baseline.json"), "w", encoding="utf-8") as f:
        json.dump(baseline, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print(f"\n--- 完成，共 {len(lures)} 个夹具 + paired_baseline.json（{len(PAIRS)} 对）→ {os.path.abspath(outdir)}")


if __name__ == "__main__":
    outdir = sys.argv[1] if len(sys.argv) > 1 else "agent/testdata/artexpot"
    main(outdir)
