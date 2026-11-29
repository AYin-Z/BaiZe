package db

import "testing"

// 三阶段链路分析判据单测：验证确定性判据、黑盒容忍、结果验证缺口识别。

func TestValidateEvidenceChainComplete(t *testing.T) {
	// 完整三阶段证据链：触发点定位 + source->sink 路径 + 前置条件 + 安全控制核查。
	stages := ValidateEvidenceChain(
		"app/handler.go:42 参数 user_id",     // 阶段1：文件:行号+参数
		"HTTP 参数 -> 服务端 SQL 拼接 -> 数据库",     // 阶段2：source->sink
		"需认证；前置状态：登录用户可访问",                 // 阶段2：前置条件
		"可读取全部用户数据",                        // impact
		"框架参数化查询拦截，WAF 未放行；Checklist 验证通过", // 阶段3：安全控制核查
	)
	if len(stages) != 3 {
		t.Fatalf("expected 3 stages, got %d", len(stages))
	}
	for i, s := range stages {
		if !s.Pass {
			t.Errorf("stage %d (%s) should pass: note=%q", s.Stage, s.Name, s.Note)
		}
		if s.Stage != i+1 {
			t.Errorf("stage order mismatch: index %d has stage %d", i, s.Stage)
		}
	}
}

func TestValidateEvidenceChainMissingResultVerify(t *testing.T) {
	// 阶段1/2 完整但缺阶段3（无安全控制核查）→ 阶段3 未通过（保守）。
	stages := ValidateEvidenceChain(
		"handler.go:42",           // 阶段1 通过
		"src -> sink",             // 阶段2 通过（source+sink 词）
		"前置状态：admin 会话",           // 阶段2 通过
		"可读写任意文件",                 // impact
		"复现：curl -X POST /upload", // evidence 无防护核查
	)
	if !stages[0].Pass || !stages[1].Pass {
		t.Fatalf("stages 1-2 should pass: %+v", stages[:2])
	}
	if stages[2].Pass {
		t.Errorf("stage 3 should NOT pass without result-verify markers: %+v", stages[2])
	}
	if stages[2].Note == "" {
		t.Errorf("stage 3 should carry a conservative note")
	}
}

func TestValidateEvidenceChainBlackboxTolerated(t *testing.T) {
	// 黑盒场景：无源码级触发点，但请求定位 + 语义数据流 → 阶段1/2 部分通过，不硬性拒绝。
	stages := ValidateEvidenceChain(
		"POST /api/login 参数 password", // 请求定位（触发点定位词）
		"password 参数 -> 服务端 -> SQL",   // 语义路径
		"",                            // 缺 repro_conditions
		"登录绕过",                        // impact
		"返回 200 + 无鉴权",                // evidence
	)
	if !stages[0].Pass {
		t.Errorf("stage 1 should pass with request locator: %+v", stages[0])
	}
	if !stages[1].Partial {
		t.Errorf("stage 2 should be partial (missing repro_conditions): %+v", stages[1])
	}
	if stages[1].Pass {
		t.Errorf("stage 2 should not fully pass without repro_conditions")
	}
}

func TestValidateEvidenceChainOneShotReport(t *testing.T) {
	// 「一次性报告」：只有 summary/evidence，无任何证据链字段 → 阶段1/2/3 全未通过。
	stages := ValidateEvidenceChain("", "", "", "影响面", "仅自述无独立验证")
	for i, s := range stages {
		if s.Pass || s.Partial {
			t.Errorf("stage %d should not pass for one-shot report: %+v", i+1, s)
		}
	}
	if !stages[2].Pass == false {
		// stage3 未提及防护 → 未通过，符合预期
	}
}

func TestValidateEvidenceChainTriggerPointLocator(t *testing.T) {
	cases := []struct {
		tp       string
		expected bool // Pass 预期
	}{
		{"app/handler.go:42 user_id", true}, // 文件:行号+参数
		{"handler.go:42", true},             // 文件:行号
		{"src/main.go:1024", true},          // 文件:行号
		{"POST /api/upload 参数 file", true},  // 请求定位
		{"接口 /api/v1/users sink", true},     // 接口/sink 定位词
		{"用户输入参数可控", true},                  // 参数定位词
		{"", false},                         // 空 → 未通过
		{"大概可能受影响", false},                  // 无定位 → partial（非 Pass）
	}
	for _, c := range cases {
		stages := ValidateEvidenceChain(c.tp, "a -> b", "前置", "", "")
		if stages[0].Pass != c.expected {
			t.Errorf("triggerPoint=%q: Pass=%v want %v (partial=%v note=%q)",
				c.tp, stages[0].Pass, c.expected, stages[0].Partial, stages[0].Note)
		}
	}
}

func TestValidateEvidenceChainSourceSinkVariants(t *testing.T) {
	// data_flow 的 source->sink 判定：显式 "->" 或 source+sink 词均识别。
	flowCases := []struct {
		flow   string
		expect bool
	}{
		{"input -> sql -> db", true},
		{"source parameter reaches sink", true},
		{"参数 -> 服务端 -> 数据库", true}, // "->" 即算
		{"无路径描述", false},
	}
	for _, c := range flowCases {
		stages := ValidateEvidenceChain("handler.go:1", c.flow, "前置", "", "")
		// 只断言完全通过（Pass）代表 hasFlow：repro_conditions 已非空，阶段2 的
		// Pass 完全取决于 data_flow 是否给出 source->sink 路径。
		got := stages[1].Pass
		if got != c.expect {
			t.Errorf("flow=%q: hasFlow=%v want %v (partial=%v note=%q)", c.flow, got, c.expect, stages[1].Partial, stages[1].Note)
		}
	}
}

func TestApplyEvidenceChainGuard(t *testing.T) {
	// 阶段3 未通过 + 自报 high → 降 medium（保守，证据不足）。
	sev, notes := ApplyEvidenceChainGuard("high", ValidateEvidenceChain("h.go:1", "a -> b", "前置", "", "无防护核查"))
	if sev != "medium" {
		t.Errorf("expected severity downgrade to medium, got %q", sev)
	}
	if len(notes) == 0 {
		t.Errorf("expected conservative notes")
	}

	// 阶段3 未通过 + 自报 critical → 降 medium。
	sev, _ = ApplyEvidenceChainGuard("critical", ValidateEvidenceChain("h.go:1", "a -> b", "前置", "", ""))
	if sev != "medium" {
		t.Errorf("critical should downgrade to medium, got %q", sev)
	}

	// 阶段3 未通过 + 自报 low → 不降（本就低，无需保守化）。
	sev, _ = ApplyEvidenceChainGuard("low", ValidateEvidenceChain("h.go:1", "a -> b", "前置", "", ""))
	if sev != "low" {
		t.Errorf("low should stay low, got %q", sev)
	}

	// 阶段3 通过（有安全控制核查）+ 自报 high → 保持 high（可信结论）。
	sev, _ = ApplyEvidenceChainGuard("high", ValidateEvidenceChain("h.go:1", "a -> b", "前置", "", "WAF 拦截 + 参数化查询 + Checklist 验证通过"))
	if sev != "high" {
		t.Errorf("high with result-verify should stay high, got %q", sev)
	}

	// 空 stages（防御）：不降级、无 panic。
	sev, _ = ApplyEvidenceChainGuard("high", nil)
	if sev != "high" {
		t.Errorf("nil stages should keep severity, got %q", sev)
	}

	// 阶段1/2 缺失但阶段3 通过 + 自报 high → 不降级（黑盒容忍，只提示）。
	sev, notes = ApplyEvidenceChainGuard("high", ValidateEvidenceChain("", "", "", "", "WAF 拦截验证通过"))
	if sev != "high" {
		t.Errorf("blackbox tolerated, should keep high, got %q", sev)
	}
	if len(notes) == 0 {
		t.Errorf("expected hint notes for missing stage 1/2")
	}
}
