package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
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
