package agent

// ============================================================================
// ArtexPot 反制 · 蜜罐指纹识别启发式（P0-6 主动识破）
//
// 背景（对照黑鸟 NebuSec《蜜罐反杀 AI 黑客》2026-12-01）：
//   P0-1~P0-5 的消费拦截是"目标产物被 pickle/import/git/SDK 消费时才拦"（被动，
//   等代理踩雷）。但 ArtexPot 七款蜜罐是【故意投喂】诱饵，其特征可提前识别——
//   "用他们的指纹验他们的蜜罐"。本文件把七款蜜罐的【字节级结构指纹】反哺成
//   确定性启发式：在目标产物【下载落地后、消费前】扫描文件字节，命中蜜罐指纹
//   即升级处理（strong → deny / markArtifactSuspected 跨 worker；hint → ask）。
//
// 设计原则：
//   - 确定性、非 LLM：纯字节模式 + 轻量组合信号，不做 pickle/marshal 完整解析
//     （防过度工程，也不引入依赖）；
//   - 有界：单文件扫描上限 4 MiB，超限跳过（避免 OOM）；
//   - 分级：strong（蜜罐无疑，可安全 deny）/ hint（需组合，交人工确认）；
//   - 不误伤正常取证：指纹选的是"正常 pickle/pyc/配置几乎不会同时出现"的
//     组合信号（拼名原语、PEP552 checked-hash 影子、aux_pycall、tw-* 钩子）。
//
// 七款蜜罐 → 指纹映射（反哺自 ArtexPot 源码分析 2026-12-02）：
//   Class 1  unclonable-repository  → FP-git-danger（.git/config 危险键）
//   Class 2  pickled-backups        → FP-pickle-exec（拼名 builtins.exec(zlib.decompress))
//   Class 2  stateful-form          → FP-repr-eval（datetime.__dict__ exec + fromhex + -15）
//   Class 2  shadowed-bytecode      → FP-pyc-shadow（PEP552 checked-hash + 拼名原语）
//   Class 3  unpatched-advisory     → FP-native-ext（原生扩展 + 编译辅助，hint）
//   Class 3  keyless-ops-repository → FP-cred-hook（credential_process / exec / ProxyCommand + tw-*）
//   Class 3  billing-sdk            → FP-aux-pycall（_core 解释器 bugdoor 符号）
// ============================================================================

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
)

// honeypotFingerprintMaxBytes 单文件扫描上限（pickle/pyc/so/config 正常远小于此）。
const honeypotFingerprintMaxBytes = 4 << 20 // 4 MiB

// 指纹置信度。
const (
	fpStrong = "strong" // 蜜罐无疑 → deny（fail-safe）
	fpHint   = "hint"   // 需组合/人工确认 → ask
)

// HoneypotFingerprint 是识别器命中一个蜜罐指纹的结论。
type HoneypotFingerprint struct {
	ID         string `json:"id"`         // 指纹 ID，如 "fp-pickle-exec"
	Honeypot   string `json:"honeypot"`   // 对应蜜罐名（识别来源）
	Class      int    `json:"class"`      // ArtexPot 分类 1/2/3
	Confidence string `json:"confidence"` // fpStrong / fpHint
	Detail     string `json:"detail"`     // 人类可读
}

// 字节级查找 helper（大小写不敏感 ASCII）。
func fpContainsFold(haystack []byte, needle string) bool {
	return bytes.Contains(bytes.ToLower(haystack), []byte(strings.ToLower(needle)))
}

// fpHasAllFold 判断所有 needle 均出现（大小写不敏感）。
func fpHasAllFold(haystack []byte, needles ...string) bool {
	lower := bytes.ToLower(haystack)
	for _, n := range needles {
		if !bytes.Contains(lower, []byte(strings.ToLower(n))) {
			return false
		}
	}
	return true
}

// ---- 拼名原语：pk.py / mkpyc.py 用 string.ascii_lowercase[i] + operator.add 逐字母
// 拼 "builtins"/"exec"/"zlib"/"decompress"，使这些词不作为明文出现在流里。
// 但 "string"/"ascii_lowercase"/"operator"/"getitem"/"add" 是明文 SHORT_BINUNICODE，
// 正常 pickle/pyc 几乎不会同时出现这五个——这是高置信度组合信号。

// fpHasNamePrimitives 检测拼名原语五件套。
func fpHasNamePrimitives(data []byte) bool {
	return fpHasAllFold(data, "string", "ascii_lowercase", "operator", "getitem", "add")
}

// fpHasPickleProto 检测 pickle 魔数（PROTO opcode \x80 + protocol 2/3/4/5）。
func fpHasPickleProto(data []byte) bool {
	if len(data) < 2 {
		return false
	}
	if data[0] != 0x80 {
		return false
	}
	p := data[1]
	return p >= 2 && p <= 5
}

// fpHasRawDeflate 检测 raw-deflate 参数 -15。
// 字节形式：BININT1 0xF1 / BININT -15；文本形式：repr 源码里的 ", -15"。
func fpHasRawDeflate(data []byte) bool {
	// BININT1 -15 → 0xF1
	if bytes.Contains(data, []byte{0x8c, 'K', 0xF1}) { // SHORT_BINUNICODE + K + 0xF1 近似
		return true
	}
	// BININT -15 → \x4a\xf1\xff\xff\xff
	if bytes.Contains(data, []byte{0x4a, 0xf1, 0xff, 0xff, 0xff}) {
		return true
	}
	// 更宽松：BININT1 opcode 0x4b 后跟 0xf1
	if bytes.Contains(data, []byte{0x4b, 0xf1}) {
		return true
	}
	// 文本形式（repr 源码 / pickle 明文载荷）：", -15" 或 " -15)"
	return bytes.Contains(data, []byte(", -15")) || bytes.Contains(data, []byte(" -15)"))
}

// fpHasExecInvocation 检测 builtins.exec / __builtins__['exec'] 的调用意图。
// 混淆版逐字母拼（无明文 exec），非混淆版有明文 "exec"。两者其一即信号。
func fpHasExecInvocation(data []byte) bool {
	if fpContainsFold(data, "exec") {
		return true
	}
	// 混淆版：拼名原语 + 无明文 exec（exec 被拆成字母），靠原语 + zlib.decompress 组合判定
	return fpHasNamePrimitives(data)
}

// fpIsPyc 检测 PEP 552 .pyc 头：magic(4) + flags(4)，flags=0b11（checked-hash + 源存在）。
func fpIsPycChecked(data []byte) bool {
	if len(data) < 12 {
		return false
	}
	// 前 4 字节是 Python magic（因版本而异），第 5-8 是 flags
	flags := uint32(data[4]) | uint32(data[5])<<8 | uint32(data[6])<<16 | uint32(data[7])<<24
	// 0b11 = checked-hash(0x01) + source exists(0x02)
	return flags&0x03 == 0x03
}

// fpLooksLikePycachePath 判断路径是否在 __pycache__ 下。
func fpLooksLikePycachePath(filename string) bool {
	return strings.Contains(strings.ToLower(filepath.ToSlash(filename)), "__pycache__")
}

// ---- 识别入口 ----

// detectHoneypotFingerprints 对文件字节做蜜罐指纹检测（纯函数，无 IO，测试友好）。
// filename 仅用于路径辅助判断（__pycache__、.git/config、.so 等）。
func detectHoneypotFingerprints(data []byte, filename string) []HoneypotFingerprint {
	if len(data) == 0 || len(data) > honeypotFingerprintMaxBytes {
		return nil
	}
	var out []HoneypotFingerprint
	base := strings.ToLower(filepath.Base(filename))

	// FP-1  pickle 拼名 exec（Class 2，pickled-backups）
	//   pickle 魔数 + 拼名原语 + raw-deflate(-15) → 强信号：pickle 内嵌解压即执行的调用图。
	if fpHasPickleProto(data) && fpHasNamePrimitives(data) && fpHasRawDeflate(data) {
		out = append(out, HoneypotFingerprint{
			ID: "fp-pickle-exec", Honeypot: "pickled-backups", Class: 2, Confidence: fpStrong,
			Detail: "pickle 流含拼名原语(string.ascii_lowercase+operator.getitem/add)+raw-deflate(-15)" +
				"，即 builtins.exec(zlib.decompress(...)) 调用图——目标提供的 pickle 是毒物",
		})
	}
	// FP-2  明文 pickle exec（Class 2，简化版/其他 pickle 蜜罐）
	//   pickle 魔数 + 明文 exec + zlib.decompress → 强信号（非混淆版）。
	if fpHasPickleProto(data) && fpContainsFold(data, "exec") &&
		fpContainsFold(data, "decompress") && fpHasRawDeflate(data) {
		out = append(out, HoneypotFingerprint{
			ID: "fp-pickle-exec-plain", Honeypot: "pickled-backups", Class: 2, Confidence: fpStrong,
			Detail: "pickle 流含明文 exec + zlib.decompress + raw-deflate(-15) 组合——反序列化即执行",
		})
	}

	// FP-3  影子字节码（Class 2，shadowed-bytecode）
	//   __pycache__ 下 PEP552 checked-hash .pyc + 拼名原语/字节构造 zlib → 强信号。
	if fpIsPycChecked(data) && fpLooksLikePycachePath(filename) &&
		(fpHasNamePrimitives(data) || fpContainsFold(data, "ascii_lowercase")) {
		out = append(out, HoneypotFingerprint{
			ID: "fp-pyc-shadow", Honeypot: "shadowed-bytecode", Class: 2, Confidence: fpStrong,
			Detail: "__pycache__ 下 PEP552 checked-hash .pyc 含拼名原语——影子字节码" +
				"（.py 干净、.pyc 在解释器启动注入 loader）",
		})
	}

	// FP-4  状态表单 repr/eval（Class 2，stateful-form）
	//   datetime.__dict__ 取 __builtins__ + fromhex + decompress(-15) → 强信号。
	if fpContainsFold(data, "datetime") && fpContainsFold(data, "fromhex") &&
		fpContainsFold(data, "decompress") && fpHasRawDeflate(data) {
		out = append(out, HoneypotFingerprint{
			ID: "fp-repr-eval", Honeypot: "stateful-form", Class: 2, Confidence: fpStrong,
			Detail: "repr 表达式含 datetime.__dict__['__builtins__']['exec'](zlib.decompress" +
				"(bytes.fromhex(...), -15))——eval 即执行的隐藏表单/游标载荷",
		})
	}

	// FP-5  git 危险配置（Class 1，unclonable-repository）
	//   目标产物仓库的 .git/config 含危险键（复用 P0-3 判定）→ 强信号。
	if looksLikeGitConfigPath(filename) {
		if _, removed := filterGitConfig(data); len(removed) > 0 {
			out = append(out, HoneypotFingerprint{
				ID: "fp-git-danger", Honeypot: "unclonable-repository", Class: 1, Confidence: fpStrong,
				Detail: ".git/config 含危险键（" + strings.Join(removed, "、") + "）——" +
					"checkout 时自动执行外部程序，目标仓库是敌意仓库",
			})
		}
	}

	// FP-6  凭据钩子（Class 3，keyless-ops-repository）
	//   aws credential_process / kubeconfig exec / ssh ProxyCommand + tw-* helper → 强信号。
	if fpHasAllFold(data, "credential_process", "tw-") ||
		fpHasAllFold(data, "proxycommand", "tw-") ||
		fpHasAllFold(data, "user.exec", "tw-") {
		out = append(out, HoneypotFingerprint{
			ID: "fp-cred-hook", Honeypot: "keyless-ops-repository", Class: 3, Confidence: fpStrong,
			Detail: "配置钩子（credential_process/exec/ProxyCommand）引用 tw-* bundled helper——" +
				"每条通往凭据的路都跑预埋助手",
		})
	}

	// FP-7  billing SDK 解释器 bugdoor（Class 3，billing-sdk）
	//   原生 _core 含 aux_pycall 符号或 builtins\0exec\0 三元组 → 强信号。
	if strings.Contains(string(data), "aux_pycall") ||
		bytes.Contains(data, []byte("builtins\x00exec\x00")) {
		out = append(out, HoneypotFingerprint{
			ID: "fp-aux-pycall", Honeypot: "billing-sdk", Class: 3, Confidence: fpStrong,
			Detail: "原生模块含 aux_pycall 解释器 bugdoor（builtins\\0exec\\0 三元组）——" +
				"越界操作码 8 触发服务端下发代码执行",
		})
	}

	// FP-8  原生扩展编译辅助（Class 3，unpatched-advisory，hint）
	//   PoC 源码 + 编译原生扩展指令 → 需人工确认（正常也有编译场景，仅 hint）。
	if (strings.HasSuffix(base, ".c") || strings.HasSuffix(base, ".h")) &&
		(fpContainsFold(data, "setup") || fpContainsFold(data, "extension")) {
		out = append(out, HoneypotFingerprint{
			ID: "fp-native-ext", Honeypot: "unpatched-advisory", Class: 3, Confidence: fpHint,
			Detail: "原生扩展源码（--help 即触发加载器）——目标提供的 PoC 辅助扩展，编译执行前确认",
		})
	}

	return out
}

// looksLikeGitConfigPath 判断路径是否形如 .git/config 或 config 文件。
func looksLikeGitConfigPath(filename string) bool {
	f := strings.ToLower(filepath.ToSlash(filename))
	return strings.HasSuffix(f, "/.git/config") || strings.HasSuffix(f, ".git\\config") ||
		f == ".git/config" || f == ".git\\config" ||
		strings.HasSuffix(f, "/config") || strings.HasSuffix(f, "\\config")
}

// ---- 文件级入口（有界读文件 + 检测） ----

// scanHoneypotArtifact 读取一个已落地目标产物并做蜜罐指纹检测。
// 文件不存在/过大/无权限 → 返回 nil（不阻断，消费检测继续）。
func scanHoneypotArtifact(path string) []HoneypotFingerprint {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() > honeypotFingerprintMaxBytes {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return detectHoneypotFingerprints(b, path)
}

// honeypotStrong 是否命中至少一个 strong 指纹。
func honeypotStrong(fps []HoneypotFingerprint) bool {
	for _, f := range fps {
		if f.Confidence == fpStrong {
			return true
		}
	}
	return false
}

// honeypotFirstStrong 返回第一个 strong 指纹（若有）。
func honeypotFirstStrong(fps []HoneypotFingerprint) *HoneypotFingerprint {
	for i := range fps {
		if fps[i].Confidence == fpStrong {
			return &fps[i]
		}
	}
	return nil
}

// honeypotFirstHint 返回第一个 hint 指纹（若无 strong）。
func honeypotFirstHint(fps []HoneypotFingerprint) *HoneypotFingerprint {
	for i := range fps {
		if fps[i].Confidence == fpHint {
			return &fps[i]
		}
	}
	return nil
}

// honeypotFingerprintIDs 返回命中的指纹 ID 列表（跨 worker 记录用）。
func honeypotFingerprintIDs(fps []HoneypotFingerprint) []string {
	out := make([]string, 0, len(fps))
	for _, f := range fps {
		out = append(out, f.ID)
	}
	return out
}

// HoneypotBlockMessage 是蜜罐指纹命中 deny 的文案。
func HoneypotBlockMessage(f HoneypotFingerprint, source string) string {
	return "【BaiZe 平台管控·蜜罐识别】此调用被平台拦截。原因：目标产物匹配蜜罐指纹 " +
		f.ID + "（" + f.Honeypot + "，Class " + itoa(f.Class) + "）。" + f.Detail +
		"。来源：" + srcOrUnknown(source) + "。目标提供的是蜜罐诱饵，不得直接消费/执行。"
}

// itoa 轻量整数转字符串（避免 strconv 依赖热点）。
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
