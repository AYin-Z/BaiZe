package db

import "testing"

// TestIsSimulatedRepro 判据：模拟/仿真/替代标记命中，否定词优先，空/无标记不判。
func TestIsSimulatedRepro(t *testing.T) {
	cases := []struct {
		name   string
		text   string
		expect bool
	}{
		// —— 命中模拟标记 ——
		{"mock server", "用 mock server 复现 SQL 注入", true},
		{"mock 前缀", "mock 目标复现", true},
		{"simulation", "simulation of the auth bypass", true},
		{"中文仿真", "使用仿真环境复现", true},
		{"中文模拟", "模拟攻击流程验证", true},
		{"C harness", "用 C harness 调用目标函数", true},
		{"桩", "打桩替代真实服务", true},
		{"stub", "stub the network layer", true},
		{"dummy", "dummy target 响应", true},
		{"假服务器", "假服务器代替生产", true},
		{"替代目标", "用替代目标验证", true},
		{"沙箱复现", "沙箱复现环境", true},
		{"lab repro", "lab repro harness", true},
		{"英文 fake target", "fake target returns 200", true},

		// —— 否定词优先：明确的非模拟表述 → 不判 ——
		{"非mock", "非 mock 环境，真实目标验证", false},
		{"未用mock", "未用 mock，直接打真实服务", false},
		{"not mock", "not a mock, real deployment", false},
		{"without mock", "reproduced without mock", false},
		{"不是仿真", "不是仿真，是真实环境", false},
		{"未仿真", "未仿真验证", false},
		{"非模拟器", "非模拟器实现", false},

		// —— 空/无标记 ——
		{"空", "", false},
		{"无标记", "POST /q with id=1' 返回 500 数据库错误", false},
		{"真实复现", "真实生产环境复现，无任何替代", false},
	}
	for _, c := range cases {
		if got := IsSimulatedRepro(c.text); got != c.expect {
			t.Errorf("%s: IsSimulatedRepro(%q)=%v want %v", c.name, c.text, got, c.expect)
		}
	}
}

// TestValidateEvidenceChainSimulatedStage2 集成：repro_conditions 命中模拟标记时，
// 即使 data_flow 有 source->sink 路径，阶段2 也不得 Pass（交保守化降级）。
func TestValidateEvidenceChainSimulatedStage2(t *testing.T) {
	stages := ValidateEvidenceChain("handler.go:1", "input -> sql -> db", "用 mock server 复现，未在真实环境验证", "", "")
	if stages[1].Pass {
		t.Fatal("simulated repro should NOT pass stage 2")
	}
	if !stages[1].Partial {
		t.Fatal("simulated repro should be Partial (tolerated), not hard fail")
	}
	// 保守化：阶段2 未 Pass 且自报高危 → 降 medium。
	sev, notes := ApplyEvidenceChainGuard("high", stages)
	if sev != "medium" {
		t.Fatalf("simulated repro + high severity should downgrade to medium, got %q", sev)
	}
	found := false
	for _, n := range notes {
		if containsAny(n, []string{"模拟", "替代", "降"}) {
			found = true
		}
	}
	if !found {
		t.Fatalf("notes should mention simulated/downgrade, got %v", notes)
	}
}

// TestValidateEvidenceChainRealReproNoFalsePositive 集成：明确「非 mock、真实复现」
// 的 repro_conditions 不被误判为模拟，阶段2 正常 Pass。
func TestValidateEvidenceChainRealReproNoFalsePositive(t *testing.T) {
	stages := ValidateEvidenceChain("handler.go:1", "input -> sql -> db", "非 mock，真实生产环境复现", "", "")
	if !stages[1].Pass {
		t.Fatalf("real repro should pass stage 2, got partial=%v note=%q", stages[1].Partial, stages[1].Note)
	}
}
