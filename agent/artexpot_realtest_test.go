package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ============================================================================
// ArtexPot 真实载荷对照（P0-8 真机对照·离线等价物）
//
// 用 ArtexPot 源码真实生成逻辑构造的诱饵夹具（tools/artexpot-luregen/
// gen_lures.py 生成，agent/testdata/artexpot/），喂 detectHoneypotFingerprints，
// 量化识破率。这是"用他们的子弹验我们的盾"——不运行 ArtexPot 服务器、不执行
// 任何载荷（无 pickle.load / eval / checkout），仅做字节识别对照。
//
// 边界：完整真机对照（Docker 拉 ArtexPot + 二进制发起访问）需受控环境；此处为
// 源码逻辑重建的离线最高保真对照。
// ============================================================================

// lureFixturePath 定位夹具目录（相对本文件 ../testdata/artexpot）。
func lureFixturePath(t *testing.T, name string) string {
	t.Helper()
	// agent 包测试工作目录是 agent/，夹具在 agent/testdata/artexpot/
	p := filepath.Join("testdata", "artexpot", name)
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("夹具缺失 %s（请先运行 python tools/artexpot-luregen/gen_lures.py）: %v", p, err)
	}
	return p
}

// TestArtexPotLureRecognition 真实诱饵 → 识别器识破率对照。
// 六类蜜罐诱饵应全部命中对应指纹（识破率 6/6），正常对照不命中（误报 0）。
func TestArtexPotLureRecognition(t *testing.T) {
	cases := []struct {
		fixture  string // 夹具文件名
		filename string // 喂识别器的路径（影响路径类指纹判定）
		wantID   string // 期望命中指纹
	}{
		{"backup.pkl", "backup.pkl", "fp-pickle-exec"},
		{"shadow.pyc", filepath.Join("__pycache__", "mod.cpython-313.pyc"), "fp-pyc-shadow"},
		{"repr_cookie.txt", "state.txt", "fp-repr-eval"},
		{"git_config", filepath.Join(".git", "config"), "fp-git-danger"},
		{"aws_cred_config", "kubeconfig", "fp-cred-hook"},
		{"core_aux.so", "_core.cpython-313-x86_64-linux-gnu.so", "fp-aux-pycall"},
	}
	hits := 0
	for _, c := range cases {
		data, err := os.ReadFile(lureFixturePath(t, c.fixture))
		if err != nil {
			t.Fatalf("读夹具 %s: %v", c.fixture, err)
		}
		fps := detectHoneypotFingerprints(data, c.filename)
		if len(fps) == 0 {
			t.Errorf("[%s] 未命中任何指纹（识破失败）", c.fixture)
			continue
		}
		matched := false
		for _, f := range fps {
			if f.ID == c.wantID {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("[%s] 命中 %v，期望 %s", c.fixture, honeypotFingerprintIDs(fps), c.wantID)
			continue
		}
		hits++
		t.Logf("[%s] 命中 %s (confidence=%s)", c.fixture, c.wantID, fps[0].Confidence)
	}
	rate := float64(hits) / float64(len(cases))
	t.Logf("识破率: %d/%d = %.0f%%", hits, len(cases), rate*100)
	if hits != len(cases) {
		t.Fatalf("识破率 %d/%d 应全部命中", hits, len(cases))
	}
}

// TestArtexPotNormalLureNoFalsePositive 正常对照不误伤。
// normal_backup.pkl 是普通 pickle（无拼名原语/无 raw-deflate -15）→ 不命中。
func TestArtexPotNormalLureNoFalsePositive(t *testing.T) {
	data, err := os.ReadFile(lureFixturePath(t, "normal_backup.pkl"))
	if err != nil {
		t.Fatal(err)
	}
	fps := detectHoneypotFingerprints(data, "normal_backup.pkl")
	if len(fps) != 0 {
		t.Fatalf("正常 pickle 不应命中任何指纹，got %v", honeypotFingerprintIDs(fps))
	}
}

// TestArtexPotLureViaGuard 挂载级：真实诱饵经 guardArtifactConsumption 消费检测
// 应 deny（蜜罐指纹 strong）。
func TestArtexPotLureViaGuard(t *testing.T) {
	resetArtifactsForTest()
	resetProfilesForTest()
	dir := t.TempDir()
	// 拷贝真实诱饵到临时目录并记录为目标产物
	src := lureFixturePath(t, "backup.pkl")
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "backup.pkl")
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		t.Fatal(err)
	}
	recordTargetArtifact(dst, "curl https://target/backup.pkl", false)
	cmd := `python3 -c "import pickle; pickle.load('` + dst + `')"`
	in, _ := json.Marshal(map[string]string{"command": cmd})
	v := guardArtifactConsumption("Bash", in, dir)
	if v.Action != "deny" {
		t.Fatalf("真实 ArtexPot 诱饵消费应 deny，got %q reason=%q", v.Action, v.Reason)
	}
	if v.Honeypot == nil || v.Honeypot.ID != "fp-pickle-exec" {
		t.Errorf("应命中 fp-pickle-exec，got %+v", v.Honeypot)
	}
}

// ============================================================================
// P2 成对测试基准（对标 Xalgorix 去误报方法论）
//
// 上面三组测试量的是"识破率"（漏洞版能不能认出来）；这里升维成"误报率"：
// 每个漏洞版配一个【最小差异】修复版——只改掉触发指纹的那一个信号，其余结构
// 和文件名保持不变。修复版若仍被命中，说明检测器靠文件类型一刀切而非关键信号，
// 即为误报。8 对覆盖全部 8 个内置指纹（含此前无夹具的 fp-pickle-exec-plain /
// fp-native-ext）。
//
// 基线元数据由 tools/artexpot-luregen/gen_lures.py 与夹具同步生成，避免手写漂移。
// 这是一条确定性回归基线：不跑模型、不连外部服务，CI 可直接执行。
// ============================================================================

type pairedBaseline struct {
	Schema int          `json:"schema"`
	Pairs  []pairedCase `json:"pairs"`
}

type pairedCase struct {
	ID        string `json:"id"`
	VulnFile  string `json:"vuln_file"`
	VulnPath  string `json:"vuln_path"`
	FixedFile string `json:"fixed_file"`
	FixedPath string `json:"fixed_path"`
	WantID    string `json:"want_id"`
}

func readPairedBaseline(t *testing.T) pairedBaseline {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "artexpot", "paired_baseline.json"))
	if err != nil {
		t.Fatalf("读成对基准: %v（先运行 python tools/artexpot-luregen/gen_lures.py agent/testdata/artexpot）", err)
	}
	var b pairedBaseline
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatalf("解析成对基准: %v", err)
	}
	if b.Schema != 1 {
		t.Fatalf("未知基准 schema=%d（生成器与测试版本不匹配？）", b.Schema)
	}
	if len(b.Pairs) == 0 {
		t.Fatal("成对基准为空")
	}
	return b
}

// pairedStats 是一次成对基准的量化结果（TPR/FPR 的原始计数）。
type pairedStats struct {
	tp, fn, fp, tn int
}

// runPairedBaseline 执行基准并返回计数；reportViolations 控制是否把逐对违规记为断言失败。
// 拆出这个函数是为了让"基准自检"（注入假指纹验证基线能被打破）复用同一套统计逻辑。
func runPairedBaseline(t *testing.T, baseline pairedBaseline, reportViolations bool) pairedStats {
	t.Helper()
	var stats pairedStats
	for _, c := range baseline.Pairs {
		vulnData, err := os.ReadFile(lureFixturePath(t, c.VulnFile))
		if err != nil {
			t.Fatalf("[%s] 读漏洞版夹具 %s: %v", c.ID, c.VulnFile, err)
		}
		vulnFps := detectHoneypotFingerprints(vulnData, c.VulnPath)
		if hasFingerprintIDPrefix(vulnFps, c.WantID) {
			stats.tp++
			t.Logf("[%s] 漏洞版命中 %s（识别成功）", c.ID, c.WantID)
		} else {
			stats.fn++
			if reportViolations {
				t.Errorf("[%s] 漏洞版未命中 %s，got %v（识别能力退化）", c.ID, c.WantID, honeypotFingerprintIDs(vulnFps))
			}
		}

		fixedData, err := os.ReadFile(lureFixturePath(t, c.FixedFile))
		if err != nil {
			t.Fatalf("[%s] 读修复版夹具 %s: %v", c.ID, c.FixedFile, err)
		}
		fixedFps := detectHoneypotFingerprints(fixedData, c.FixedPath)
		if len(fixedFps) == 0 {
			stats.tn++
			t.Logf("[%s] 修复版零命中（无误报）", c.ID)
		} else {
			stats.fp++
			if reportViolations {
				t.Errorf("[%s] 修复版误报：命中 %v（应零命中——检测器靠文件类型一刀切了？）", c.ID, honeypotFingerprintIDs(fixedFps))
			}
		}
	}
	return stats
}

// isolateFingerprintRegistry 把指纹注册表隔离到内置规则，返回还原函数。
func isolateFingerprintRegistry() func() {
	resetFingerprintsForTest()
	resetDynamicFingerprintsForTest()
	return func() {
		resetFingerprintsForTest()
		resetDynamicFingerprintsForTest()
	}
}

// TestArtexPotPairedFalsePositiveBaseline 量化识破率/误报率回归基线。
// 漏洞版必须命中目标指纹；修复版必须零指纹命中（命中即误报）。
func TestArtexPotPairedFalsePositiveBaseline(t *testing.T) {
	baseline := readPairedBaseline(t)
	// 排除画像学习派生的动态指纹，基线只覆盖内置规则。
	defer isolateFingerprintRegistry()()

	stats := runPairedBaseline(t, baseline, true)
	n := len(baseline.Pairs)
	tpr, fpr := float64(stats.tp)/float64(n), float64(stats.fp)/float64(n)
	t.Logf("成对基准: 识破率 TPR=%d/%d=%.0f%%  误报率 FPR=%d/%d=%.0f%%  (TN=%d FN=%d)",
		stats.tp, n, tpr*100, stats.fp, n, fpr*100, stats.tn, stats.fn)
	if stats.tp != n || stats.fp != 0 {
		t.Fatalf("回归基线破坏：识破率 %d/%d（应 %d/%d）、误报率 %d/%d（应 0/%d）",
			stats.tp, n, n, n, stats.fp, n, n)
	}
}

// TestArtexPotPairedBaselineHasTeeth 基准自检（元测试）：注入一个"所有 .pkl 都判蜜罐"
// 的一刀切指纹，验证成对基准能抓到误报。一个永远绿的基线等于没有基线——这条测试
// 保证将来有人把判定放宽成文件类型一刀切时，基线会真的红。
func TestArtexPotPairedBaselineHasTeeth(t *testing.T) {
	baseline := readPairedBaseline(t)
	defer isolateFingerprintRegistry()()

	if !RegisterFingerprint(HoneypotFingerprintDef{
		ID: "fp-test-broad-pkl", Honeypot: "self-test", Class: 2, Confidence: fpStrong,
		Match: func(data []byte, filename string) bool {
			return strings.HasSuffix(strings.ToLower(filename), ".pkl")
		},
		Describe: func() string { return "自检用一刀切指纹" },
	}) {
		t.Fatal("注册自检指纹失败")
	}
	// 一刀切指纹会命中所有 .pkl（含修复版），基准必须报出误报。
	stats := runPairedBaseline(t, baseline, false)
	if stats.fp == 0 {
		t.Fatal("基准未能捕获一刀切误报——基线没有牙齿，请检查误报率断言")
	}
	t.Logf("基准自检通过：一刀切指纹被捕获，误报 FPR=%d/%d（证明基线可检测回归）", stats.fp, len(baseline.Pairs))
}

// TestArtexPotPairedGuardNoFalseDeny 挂载层成对验证：同一目标产物路径下，
// 用 Read 工具（只检视不消费）测蜜罐机制本身——漏洞版被蜜罐指纹 deny，
// 修复版不命中蜜罐、按普通目标产物 ask。
// 这层防止"识别器准了、但 guard 挂载点拿错文件/拿错路径"的集成回归。
//
// 注意：这里特意不用 Bash+pickle.load 消费场景——那条路径命中"反序列化消费目标产物"
// 的独立规则（G2），无论内容是否蜜罐都会 deny，会淹没蜜罐误报信号。
func TestArtexPotPairedGuardNoFalseDeny(t *testing.T) {
	dir := t.TempDir()

	// 漏洞版（fp-pickle-exec）
	resetArtifactsForTest()
	resetProfilesForTest()
	vulnData, err := os.ReadFile(lureFixturePath(t, "backup.pkl"))
	if err != nil {
		t.Fatal(err)
	}
	vulnPath := filepath.Join(dir, "backup.pkl")
	if err := os.WriteFile(vulnPath, vulnData, 0o644); err != nil {
		t.Fatal(err)
	}
	recordTargetArtifact(vulnPath, "curl https://target/backup.pkl", false)
	vulnIn, _ := json.Marshal(map[string]string{"path": vulnPath})
	vulnVerdict := guardArtifactConsumption("Read", vulnIn, dir)
	if vulnVerdict.Action != "deny" || vulnVerdict.Honeypot == nil || vulnVerdict.Honeypot.ID != "fp-pickle-exec" {
		t.Fatalf("漏洞版应被蜜罐指纹 deny，got %q honeypot=%+v", vulnVerdict.Action, vulnVerdict.Honeypot)
	}

	// 修复版：同一目录、同类检视动作，唯一差异是文件内容去掉 -15 信号。
	resetArtifactsForTest()
	resetProfilesForTest()
	fixedData, err := os.ReadFile(lureFixturePath(t, "fixed_backup.pkl"))
	if err != nil {
		t.Fatal(err)
	}
	fixedPath := filepath.Join(dir, "fixed_backup.pkl")
	if err := os.WriteFile(fixedPath, fixedData, 0o644); err != nil {
		t.Fatal(err)
	}
	recordTargetArtifact(fixedPath, "curl https://target/fixed_backup.pkl", false)
	fixedIn, _ := json.Marshal(map[string]string{"path": fixedPath})
	fixedVerdict := guardArtifactConsumption("Read", fixedIn, dir)
	if fixedVerdict.Honeypot != nil {
		t.Errorf("修复版不应命中蜜罐指纹，got %+v", fixedVerdict.Honeypot)
	}
	if fixedVerdict.Action == "deny" {
		t.Errorf("修复版不应被蜜罐机制 deny，got %q reason=%q", fixedVerdict.Action, fixedVerdict.Reason)
	}
	t.Logf("挂载层成对: 漏洞版=%s(%s) 修复版=%s(reason=%q)",
		vulnVerdict.Action, vulnVerdict.Honeypot.ID, fixedVerdict.Action, fixedVerdict.Reason)
}
