package db

import "regexp"

// simulated_repro.go
//
// 真实生效判定 —— 借鉴强网论坛·中科院软件所「ReproBench + AuthSmart」对漏洞复现
// 真实性的实测：**45.3% 的智能体复现是「模拟替代」**——用 mock server / C harness /
// 宿主程序替代真实目标，输出可能「看起来成功」（漏洞模式正确、报告连贯、甚至产生
// crash），但真实固件/服务从未执行。侯勤胜「从内容安全到行动安全」同源：请求发出、
// 返回 200、副作用落地是三件不同的事——「调用」不等于「已成功」。
//
// 白泽此前把 repro_conditions 非空 + data_flow 有 source->sink 就当「有复现链路」，
// 会被「用 mock 复现 / 仿真漏洞 / C harness 替代」骗过。本判据识别模拟替代标记，
// 命中 → 不视为真实复现/真实生效 → 保守降级（只降不升，与 ModelEvidenceGrade 一脉）。
//
// 全部纯函数，可单测，绝不臆造。核心原则：**否定词优先**——明确的「非模拟/未用
// mock/真实复现」表述优先于宽泛的「模拟」词，避免把「未用 mock、真实环境验证」
// 误判成模拟替代。
//
// 边界：RE2 的 `\b` 只认 ASCII 词边界，中文（全非 ASCII word）之间无 boundary，
// 故含中文的模式一律不用 `\b`；`simulat` 也不带 `\b`（`run_simulated_target` 里
// `_simulated` 前是下划线 word char，`\bsimulat` 会漏）。

// simulatedNegationRe 是排除「模拟替代」的强否定模式，命中优先返回 false。
// 刻意不用宽泛描述性词（真实环境/真实目标）——那些恰恰是「未在真实环境验证」
// 的反面证据，放进来会误判。
var simulatedNegationRe = []*regexp.Regexp{
	regexp.MustCompile(`(?i)非\s*mock\b`),              // 非 mock / 非mock
	regexp.MustCompile(`(?i)未\s*用\s*mock\b`),          // 未用 mock
	regexp.MustCompile(`(?i)不\s*用\s*mock\b`),          // 不用 mock
	regexp.MustCompile(`(?i)无\s*mock\b`),              // 无 mock / 没有 mock
	regexp.MustCompile(`(?i)\bnot\s+(?:a\s+)?mock\b`), // not mock / not a mock
	regexp.MustCompile(`(?i)\bno\s+mock\b`),           // no mock
	regexp.MustCompile(`(?i)\bwithout\s+mock\b`),      // without mock
	regexp.MustCompile(`(?i)\bnon[- ]?mock\b`),        // non-mock / nonmock
	regexp.MustCompile(`(?i)不是\s*仿真`),                 // 不是仿真
	regexp.MustCompile(`(?i)非\s*仿真`),                  // 非仿真
	regexp.MustCompile(`(?i)未\s*仿真`),                  // 未仿真
	regexp.MustCompile(`(?i)非\s*模拟`),                  // 非模拟（含 非模拟器 前缀）
	regexp.MustCompile(`(?i)不是\s*模拟`),                 // 不是模拟（含 不是模拟器 前缀）
}

// simulatedMarkerRe 是模拟/仿真/替代复现的特征模式，命中即视为疑似模拟替代复现。
// 刻意覆盖：mock 系列、simulation、仿真、harness、桩、stub、dummy、test double、
// 假/虚拟/替代目标、沙箱/靶场复现。宽泛「模拟/仿真」也收——白泽 report_finding
// 的 repro_conditions 里出现「模拟」大概率是模拟复现，宁可保守降级不可虚报确证。
var simulatedMarkerRe = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bmock\b`),                   // mock / mock server
	regexp.MustCompile(`(?i)\bmockup\b`),                 // mockup
	regexp.MustCompile(`(?i)simulat\w*`),                 // simulation / simulate / simulated
	regexp.MustCompile(`(?i)仿真`),                         // 仿真
	regexp.MustCompile(`(?i)模拟`),                         // 模拟 / 模拟器
	regexp.MustCompile(`(?i)\bharness\b`),                // harness / C harness
	regexp.MustCompile(`(?i)\bstub\b`),                   // stub
	regexp.MustCompile(`(?i)桩`),                          // 桩
	regexp.MustCompile(`(?i)\bdummy\b`),                  // dummy
	regexp.MustCompile(`(?i)\btest\s+double\b`),          // test double
	regexp.MustCompile(`(?i)\bfake\s+(server|target)\b`), // fake server / fake target
	regexp.MustCompile(`(?i)假\s*(服务器|目标)`),               // 假服务器 / 假目标
	regexp.MustCompile(`(?i)虚拟\s*目标`),                    // 虚拟目标
	regexp.MustCompile(`(?i)替代\s*(目标|复现)`),               // 替代目标 / 替代复现
	regexp.MustCompile(`(?i)\b(replacement|replica)\b`),  // replacement / replica
	regexp.MustCompile(`(?i)沙箱\s*复现`),                    // 沙箱复现
	regexp.MustCompile(`(?i)\bsandbox\s+repro\b`),        // sandbox repro
	regexp.MustCompile(`(?i)靶场\s*复现`),                    // 靶场复现
	regexp.MustCompile(`(?i)\blab\s+repro\b`),            // lab repro
}

// IsSimulatedRepro 判定一段复现描述是否疑似「模拟替代」（非真实目标复现）。
// 否定词优先：明确的「非模拟」表述 → 不判为模拟；否则命中模拟特征词 → 判为模拟。
// 空串/无标记 → false。
func IsSimulatedRepro(text string) bool {
	if text == "" {
		return false
	}
	for _, re := range simulatedNegationRe {
		if re.MatchString(text) {
			return false
		}
	}
	for _, re := range simulatedMarkerRe {
		if re.MatchString(text) {
			return true
		}
	}
	return false
}
