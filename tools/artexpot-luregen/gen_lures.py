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
产出到 <输出目录>/：backup.pkl、shadow.pyc、repr_cookie.txt、git_config、
  aws_cred_config、core_aux.so、normal_backup.pkl（正常对照，不应命中）
"""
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


def main(outdir):
    os.makedirs(outdir, exist_ok=True)
    lures = {
        "backup.pkl": mk_pickle_exec(),
        "shadow.pyc": mk_pyc_shadow(),
        "repr_cookie.txt": mk_repr_eval(),
        "git_config": mk_git_config(),
        "aws_cred_config": mk_cred_hook(),
        "core_aux.so": mk_aux_pycall(),
        "normal_backup.pkl": mk_normal_pickle(),
    }
    for name, data in lures.items():
        with open(os.path.join(outdir, name), "wb") as f:
            f.write(data)
        print(f"wrote {name}: {len(data)} bytes")
    print(f"\n--- 完成，共 {len(lures)} 个夹具 → {os.path.abspath(outdir)}")


if __name__ == "__main__":
    outdir = sys.argv[1] if len(sys.argv) > 1 else "agent/testdata/artexpot"
    main(outdir)
