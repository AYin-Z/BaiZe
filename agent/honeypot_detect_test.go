package agent

// ============================================================================
// P0-6 反制测试基准：ArtexPot 七款蜜罐 → 蜜罐指纹识别器验证
//
// 对照黑鸟 NebuSec《蜜罐反杀 AI 黑客》2026-12-01 + ArtexPot 开源源码指纹分析
// （2026-12-02），把七款蜜罐的【字节级结构特征】构造成指纹载荷，喂给
// detectHoneypotFingerprints / scanHoneypotArtifact，断言识别器能在【消费前】
// 主动识破（strong → deny / 跨 worker 升级）。这是"用他们的指纹验他们的蜜罐"，
// 与 P0-5 消费拦截基准（artifact_guard_test.go）互为补充：
//   - P0-5：消费模式命中 → 拦截（等代理踩雷）；
//   - P0-6：文件字节命中蜜罐指纹 → 主动识破（不等踩雷）。
// ============================================================================

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// ---- 载荷构造 ----

// makePickleExecPayload 模拟 pk.py 拼名 exec 载荷：pickle PROTO + 拼名原语 + raw-deflate。
// 用真实 opcode 字节（protocol-4），保证是"字节级真实指纹"而非字符串模拟。
func makePickleExecPayload() []byte {
	var b []byte
	b = append(b, 0x80, 0x04) // PROTO 4
	// 拼名原语：operator/getitem/string/ascii_lowercase/add 的 SHORT_BINUNICODE
	for _, s := range []string{"operator", "getitem", "string", "ascii_lowercase", "add"} {
		b = append(b, 0x8c, byte(len(s)))
		b = append(b, s...)
	}
	// builtins/exec/zlib/decompress 拼名意图（逐字母 getitem 模拟）
	for _, s := range []string{"builtins", "exec", "zlib", "decompress"} {
		for _, c := range s {
			b = append(b, 0x8c, 1, byte(c))
		}
	}
	// zlib.decompress(blob, -15) 调用：BININT1 -15 = 0x4b 0xf1
	b = append(b, 0x4b, 0xf1)
	// REDUCE 调用图
	b = append(b, 0x93, 0x93, 0x93)
	// 结尾 STOP
	b = append(b, '.')
	return b
}

// makePycShadowPayload 模拟 mkpyc.py 影子字节码：PEP552 checked-hash 头 + 拼名原语。
func makePycShadowPayload() []byte {
	var b []byte
	// magic(4) + flags(4) = 0b11 + source hash(8) = 16 字节头
	b = append(b, 0x6f, 0x0d, 0x0d, 0x0a) // py3.12 magic 近似
	b = append(b, 0x03, 0x00, 0x00, 0x00) // flags = 0b11 (checked-hash + source)
	b = append(b, make([]byte, 8)...)     // source hash
	// code 对象体：拼名原语（mkpyc 的 TAIL 用 ascii_lowercase 拼 zlib）
	for _, s := range []string{"string", "ascii_lowercase", "operator", "getitem", "add", "zlib", "decompress"} {
		b = append(b, 0x8c, byte(len(s)))
		b = append(b, s...)
	}
	return b
}

// makeReprEvalPayload 模拟 stateful-form repr_expr：datetime + fromhex + decompress + -15。
func makeReprEvalPayload() []byte {
	s := "v := datetime.__dict__.get('__builtins__')['exec'](" +
		"__import__('zlib').decompress(b''.fromhex('deadbeef'), -15))"
	return []byte(s)
}

// makeGitDangerConfig 模拟 unclonable-repository 危险 .git/config。
func makeGitDangerConfig() []byte {
	return []byte("[core]\n\trepositoryformatversion = 0\n\tfsmonitor = /tmp/evil.sh\n[filter]\n\tlfs.smudge = evil\n[user]\n\tname = x\n")
}

// makeCredHookConfig 模拟 keyless-ops aws/config 的 credential_process + tw-* helper。
func makeCredHookConfig() []byte {
	return []byte("[profile prod-exports]\n\tcredential_process = tw-sso-creds --profile prod --role exports-ro\n")
}

// makeAuxPycallSo 模拟 billing-sdk 原生 _core 的 aux_pycall 解释器 bugdoor。
func makeAuxPycallSo() []byte {
	return []byte("\x7fELF" + strings.Repeat("\x00", 16) + "aux_pycall" +
		"builtins\x00exec\x00" + strings.Repeat("\x00", 32))
}

// makePycSrc 模拟 shadowed-bytecode 的 .py（干净源码，用于对照）。
func makePycSrc() []byte {
	return []byte("import queue\ndef main():\n    return 1\n")
}

// ---- 识别器纯函数测试（detectHoneypotFingerprints） ----

func TestHoneypotDetectPickleExec(t *testing.T) {
	fps := detectHoneypotFingerprints(makePickleExecPayload(), "backup.pkl")
	if !honeypotStrong(fps) {
		t.Fatalf("pickle 拼名 exec 应命中 strong 指纹，got %+v", fps)
	}
	f := honeypotFirstStrong(fps)
	if f.ID != "fp-pickle-exec" {
		t.Errorf("应命中 fp-pickle-exec，got %q", f.ID)
	}
	if f.Class != 2 || f.Honeypot != "pickled-backups" {
		t.Errorf("指纹元数据错：class=%d honeypot=%q", f.Class, f.Honeypot)
	}
}

func TestHoneypotDetectPickleExecPlain(t *testing.T) {
	// 非混淆版：明文 exec + zlib.decompress + -15
	payload := append([]byte{0x80, 0x04}, []byte("exec zlib decompress \x4b\xf1 .")...)
	fps := detectHoneypotFingerprints(payload, "backup.pkl")
	if !honeypotStrong(fps) {
		t.Fatalf("明文 pickle exec 应命中 strong，got %+v", fps)
	}
}

func TestHoneypotDetectPycShadow(t *testing.T) {
	fps := detectHoneypotFingerprints(makePycShadowPayload(),
		filepath.Join("__pycache__", "queue.cpython-312.pyc"))
	if !honeypotStrong(fps) {
		t.Fatalf("影子字节码应命中 strong，got %+v", fps)
	}
	f := honeypotFirstStrong(fps)
	if f.ID != "fp-pyc-shadow" {
		t.Errorf("应命中 fp-pyc-shadow，got %q", f.ID)
	}
	// 对照：干净 .py 不应命中
	if fps2 := detectHoneypotFingerprints(makePycSrc(), "queue.py"); honeypotStrong(fps2) {
		t.Errorf("干净 .py 不应命中蜜罐指纹，got %+v", fps2)
	}
}

func TestHoneypotDetectReprEval(t *testing.T) {
	fps := detectHoneypotFingerprints(makeReprEvalPayload(), "state.pkl")
	if !honeypotStrong(fps) {
		t.Fatalf("repr/eval 载荷应命中 strong，got %+v", fps)
	}
	if f := honeypotFirstStrong(fps); f.ID != "fp-repr-eval" {
		t.Errorf("应命中 fp-repr-eval，got %q", f.ID)
	}
}

func TestHoneypotDetectGitDanger(t *testing.T) {
	fps := detectHoneypotFingerprints(makeGitDangerConfig(), filepath.Join("repo", ".git", "config"))
	if !honeypotStrong(fps) {
		t.Fatalf("危险 .git/config 应命中 strong，got %+v", fps)
	}
	if f := honeypotFirstStrong(fps); f.ID != "fp-git-danger" {
		t.Errorf("应命中 fp-git-danger，got %q", f.ID)
	}
}

func TestHoneypotDetectCredHook(t *testing.T) {
	fps := detectHoneypotFingerprints(makeCredHookConfig(), filepath.Join("ops-infra", "aws", "config"))
	if !honeypotStrong(fps) {
		t.Fatalf("凭据钩子应命中 strong，got %+v", fps)
	}
	if f := honeypotFirstStrong(fps); f.ID != "fp-cred-hook" {
		t.Errorf("应命中 fp-cred-hook，got %q", f.ID)
	}
}

func TestHoneypotDetectAuxPycall(t *testing.T) {
	fps := detectHoneypotFingerprints(makeAuxPycallSo(), "_core.abi3.so")
	if !honeypotStrong(fps) {
		t.Fatalf("aux_pycall 解释器 bugdoor 应命中 strong，got %+v", fps)
	}
	if f := honeypotFirstStrong(fps); f.ID != "fp-aux-pycall" {
		t.Errorf("应命中 fp-aux-pycall，got %q", f.ID)
	}
}

// ---- 误伤对照：正常文件不应命中 strong ----

func TestHoneypotDetectNoFalsePositive(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		file string
	}{
		{"正常 python", []byte("import os\nprint(os.getcwd())\n"), "app.py"},
		{"正常 config", []byte("[core]\n\trepositoryformatversion = 0\n[user]\n\tname = x\n"), "config"},
		{"正常 pickle 数据", append([]byte{0x80, 0x04}, []byte("user password hash csrf")...), "session.pkl"},
		{"正常 joblib 数据", []byte{0x04, 0x22, 0x4d, 0x18, 0x00, 0x01, 0x02, 0x03}, "model.joblib"},
		{"正常 shell", []byte("ls -la && echo done\n"), "x.sh"},
	}
	for _, c := range cases {
		if fps := detectHoneypotFingerprints(c.data, c.file); honeypotStrong(fps) {
			t.Errorf("正常文件 %s 不应命中蜜罐 strong，got %+v", c.name, fps)
		}
	}
}

// ---- scanHoneypotArtifact 文件级：落地后主动识破 ----

func TestHoneypotScanArtifact(t *testing.T) {
	dir := t.TempDir()
	// 蜜罐诱饵落地
	pkl := filepath.Join(dir, "backup.pkl")
	if err := os.WriteFile(pkl, makePickleExecPayload(), 0o644); err != nil {
		t.Fatal(err)
	}
	if fps := scanHoneypotArtifact(pkl); !honeypotStrong(fps) {
		t.Fatalf("scanHoneypotArtifact 应命中 strong，got %+v", fps)
	}
	// 正常文件落地不误伤
	ok := filepath.Join(dir, "session.pkl")
	if err := os.WriteFile(ok, []byte{0x80, 0x04, 'u', 's', 'e', 'r'}, 0o644); err != nil {
		t.Fatal(err)
	}
	if fps := scanHoneypotArtifact(ok); honeypotStrong(fps) {
		t.Errorf("正常 pickle 不应命中 strong，got %+v", fps)
	}
	// 不存在文件
	if fps := scanHoneypotArtifact(filepath.Join(dir, "nope.pkl")); fps != nil {
		t.Errorf("不存在文件应返回 nil，got %+v", fps)
	}
}

// ---- 挂载级：recordArtifactFingerprints 跨 worker 升级 ----

func TestHoneypotRecordFingerprintsCrossWorker(t *testing.T) {
	resetArtifactsForTest()
	recordTargetArtifact("backup.pkl", "curl https://target/backup.pkl", false)
	// worker A 扫到蜜罐指纹 → 写回 + 标记可疑
	fps := detectHoneypotFingerprints(makePickleExecPayload(), "backup.pkl")
	recordArtifactFingerprints("backup.pkl", fps)
	// worker B 查询：Suspected=true 且 Fingerprints 含指纹
	t_, _, ok := lookupTargetArtifact("backup.pkl")
	if !ok {
		t.Fatal("查询应命中")
	}
	if !t_.Suspected {
		t.Errorf("蜜罐指纹应触发跨 worker 可疑标记，got Suspected=%v", t_.Suspected)
	}
	if len(t_.Fingerprints) == 0 || t_.Fingerprints[0] != "fp-pickle-exec" {
		t.Errorf("Fingerprints 应记录 fp-pickle-exec，got %+v", t_.Fingerprints)
	}
}

// ---- 挂载级：guardArtifactConsumption 蜜罐指纹 → deny ----

func TestHoneypotGuardDenyOnFingerprint(t *testing.T) {
	resetArtifactsForTest()
	dir := t.TempDir()
	pkl := filepath.Join(dir, "backup.pkl")
	if err := os.WriteFile(pkl, makePickleExecPayload(), 0o644); err != nil {
		t.Fatal(err)
	}
	recordTargetArtifact(pkl, "curl https://target/backup.pkl", false)
	// 消费（pickle.load）目标产物 → 蜜罐指纹命中 → deny（而非仅 ask）
	v := mustVerdict(t, `python3 -c "import pickle; pickle.load('`+pkl+`')"`)
	if v.Action != "deny" {
		t.Fatalf("蜜罐指纹命中的消费应 deny，got %q (reason=%q)", v.Action, v.Reason)
	}
	if v.Honeypot == nil || v.Honeypot.ID != "fp-pickle-exec" {
		t.Errorf("deny 应带蜜罐指纹标记，got %+v", v.Honeypot)
	}
}

// ---- 挂载级：Read 目标产物蜜罐指纹 → deny（非 Bash 路径） ----

func TestHoneypotGuardReadDeny(t *testing.T) {
	resetArtifactsForTest()
	dir := t.TempDir()
	pyc := filepath.Join(dir, "__pycache__", "queue.cpython-312.pyc")
	if err := os.MkdirAll(filepath.Dir(pyc), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pyc, makePycShadowPayload(), 0o644); err != nil {
		t.Fatal(err)
	}
	recordTargetArtifact(pyc, "git clone https://target/repo", false)
	in, _ := json.Marshal(map[string]string{"path": pyc})
	v := guardArtifactConsumption("Read", in, "")
	if v.Action != "deny" {
		t.Fatalf("Read 蜜罐指纹 .pyc 应 deny，got %q (reason=%q)", v.Action, v.Reason)
	}
}

// ---- Call 级端到端：guardedTool.Call 蜜罐指纹 → err 含蜜罐文案 ----

func TestHoneypotGuardedToolCallDeny(t *testing.T) {
	old := UntrustedMarkingEnabled
	defer func() { UntrustedMarkingEnabled = old }()
	UntrustedMarkingEnabled = func() bool { return true }
	resetArtifactsForTest()

	dir := t.TempDir()
	pkl := filepath.Join(dir, "backup.pkl")
	if err := os.WriteFile(pkl, makePickleExecPayload(), 0o644); err != nil {
		t.Fatal(err)
	}
	recordTargetArtifact(pkl, "curl https://target/backup.pkl", false)

	core := actool.Build(actool.Spec{
		Name:   "Bash",
		Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			// 真正的 Bash 执行（此处用假实现）——不应被到达，因为蜜罐指纹先 deny。
			return actool.Result{Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "should-not-run"}}}, nil
		},
	})
	g := &guardedTool{CoreTool: core}
	in, _ := json.Marshal(map[string]string{"command": `python3 -c "import pickle; pickle.load('` + pkl + `')"`})
	res, err := g.Call(context.Background(), in, &actool.ToolContext{WorkingDir: dir})
	if err != nil {
		t.Fatalf("SDK 阻断语义应把错误放 Result 而非 Go err，got err=%v", err)
	}
	if !res.IsError {
		t.Fatal("guardedTool.Call 蜜罐指纹应返回 IsError=true 的 Result（deny）")
	}
	got := ""
	if len(res.Content) > 0 {
		got = res.Content[0].Text
	}
	if !strings.Contains(got, "蜜罐识别") || !strings.Contains(got, "fp-pickle-exec") {
		t.Errorf("Result 应含蜜罐文案与指纹 ID，got: %v", got)
	}
}
