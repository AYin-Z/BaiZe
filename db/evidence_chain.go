package db

import (
	"fmt"
	"strings"
)

// evidence_chain.go
//
// 三阶段链路分析判据 —— 借鉴强网论坛·深盾源代码安全「基于逻辑漏洞的检出技术原理」
// （threat-detect 攻击面发现 → clue-analysis 链路分析 → result-verify 结果验证），
// 落到白泽 report_finding 准入守卫上：把「一次报告」升级为
// 「候选威胁点 → 漏洞线索 → 可信结论」的多阶段判据。
//
// 全部为纯函数（无副作用、可单测），与 evidence_triage.go 同风格。输入一律为
// 字符串，输出为确定的判据结果，绝不臆造。核心原则与 ModelEvidenceGrade 一脉相承：
// 预测性/未证实/缺结果验证的措辞只能降级，不能升级。
//
// 三阶段语义：
//   1. 攻击面发现（threat-detect）：输入源/敏感接口/Sink/权限操作 → 候选威胁点。
//      白泽映射：trigger_point 能否定位到漏洞所在代码/请求（文件:行号+参数，或请求定位）。
//   2. 链路分析（clue-analysis）：前置条件/输入可控与代码可达/利用路径与权限校验 → 漏洞线索。
//      白泽映射：data_flow 给出 source->sink 路径，且 repro_conditions 列出认证/前置状态。
//   3. 结果验证（result-verify）：框架防护与安全封装/Checklist 验证 → 可信结论。
//      白泽映射：evidence/impact/repro_conditions 是否提及安全控制核查
//      （框架防护/安全封装/WAF/鉴权/拦截/过滤/参数化等）。这是白泽此前缺失的判据。

// EvidenceChainStage 是三阶段判据中单一阶段的评估结果。
type EvidenceChainStage struct {
	Stage   int    `json:"stage"`             // 1=攻击面发现 2=链路分析 3=结果验证
	Name    string `json:"name"`              // 中文名
	Pass    bool   `json:"pass"`              // 完全通过
	Partial bool   `json:"partial,omitempty"` // 部分通过（黑盒/半成品场景容忍）
	Note    string `json:"note,omitempty"`    // 未通过/部分通过时的说明
}

// evidenceChainStageNames 三阶段中文名。
var evidenceChainStageNames = map[int]string{
	1: "攻击面发现",
	2: "链路分析",
	3: "结果验证",
}

// resultVerifyMarkers 是阶段3「结果验证」的安全控制核查特征词（小写匹配）。
// 命中任一且未被否定词覆盖，即视为报告提及了防护/安全封装/Checklist 验证。
// 刻意不用裸词「防护/编码/校验/拦截/过滤」——它们会被「无防护」「未过滤」
// 等否定表述误命中；只保留明确正向特征词。
var resultVerifyMarkers = []string{
	"框架防护", "安全封装", "安全控制", "防护机制", "安全过滤器",
	"waf", "鉴权", "参数化", "checklist", "check list",
	"白名单", "输入验证", "输入校验", "csrf token", "签名校验", "防注入",
	"输入过滤", "输出编码",
}

// resultVerifyNegations 是阶段3「结果验证」的否定特征词（小写匹配）。
// 命中任一 → 明确未通过（报告声称防护被绕过/缺失，不能视为已做安全控制核查）。
var resultVerifyNegations = []string{
	"无防护", "未防护", "没有防护", "未过滤", "未校验", "不拦截", "未拦截",
	"无 waf", "没有 waf", "无鉴权", "未鉴权", "未参数化", "无参数化",
	"无安全控制", "无checklist", "无check list", "绕过鉴权", "绕过waf",
}

// triggerPointLocators 是阶段1「攻击面发现」触发点的定位特征词（小写匹配）。
// 触发点能定位到具体代码/请求即算通过；黑盒场景至少应能定位到请求/接口/Sink。
var triggerPointLocators = []string{
	"请求", "参数", "接口", "sink", "source", "路由", "endpoint", "handler",
	"file:", "line", "行", "处", "入口", "字段", "变量", "函数", "方法",
}

// ValidateEvidenceChain 评估 report_finding 证据链的三阶段覆盖度。
// 入参来自 report_finding 的 trigger_point / data_flow / repro_conditions / impact / evidence。
// 判定规则（确定性）：
//
//	阶段1：trigger_point 非空且能定位（文件:行号 或 含定位词）→ Pass；
//	       非空但定位弱 → Partial；空 → 未通过（提示补触发点）。
//	阶段2：data_flow 含 source->sink（"->" 或 source+sink）且 repro_conditions 非空 → Pass；
//	       二者仅其一 → Partial（黑盒/半成品容忍）；都缺 → 未通过。
//	阶段3：impact/evidence/repro_conditions 提及安全控制核查 → Pass；
//	       未提及 → 未通过（保守：缺结果验证不得当作已可信结论）。
//
// 返回长度为 3 的切片，顺序固定（阶段1/2/3）。
func ValidateEvidenceChain(triggerPoint, dataFlow, reproConditions, impact, evidence string) []EvidenceChainStage {
	stages := []EvidenceChainStage{
		{Stage: 1, Name: evidenceChainStageNames[1]},
		{Stage: 2, Name: evidenceChainStageNames[2]},
		{Stage: 3, Name: evidenceChainStageNames[3]},
	}

	// 阶段1：攻击面发现 —— 触发点是否定位到候选威胁点。
	tp := strings.TrimSpace(triggerPoint)
	switch {
	case tp == "":
		stages[0].Note = "缺 trigger_point，无法定位候选威胁点（建议补 file:line+参数 或 请求定位）"
	case looksLikeTriggerPoint(tp):
		stages[0].Pass = true
	default:
		stages[0].Partial = true
		stages[0].Note = "触发点定位较弱，建议补具体代码位置（文件:行号）或请求/接口定位"
	}

	// 阶段2：链路分析 —— 利用路径可达 + 前置条件/权限校验。
	df := strings.TrimSpace(dataFlow)
	rc := strings.TrimSpace(reproConditions)
	hasFlow := hasSourceToSink(df)
	hasRepro := rc != ""
	// 真实生效判定（ReproBench 45.3% 复现是模拟替代）：repro_conditions 疑似
	// mock/仿真/替代复现 → 即使有 source->sink 路径也不得视为真实复现链路。
	// 保守降级（只降不升）：命中则 Pass 强制为 false，交 ApplyEvidenceChainGuard 降级。
	simulated := IsSimulatedRepro(rc)
	switch {
	case simulated:
		stages[1].Partial = true
		stages[1].Note = "疑似模拟/仿真替代复现（mock/harness/替代目标，非真实目标执行）——需真实环境验证，不得当作真实复现"
	case hasFlow && hasRepro:
		stages[1].Pass = true
	case hasFlow || hasRepro:
		stages[1].Partial = true
		stages[1].Note = "链路分析不完整：data_flow 与 repro_conditions 需同时具备"
	default:
		stages[1].Note = "缺 data_flow/repro_conditions，无法证明利用路径可达与前置条件满足"
	}

	// 阶段3：结果验证 —— 安全控制核查（补白泽缺失判据）。
	// 明确否定表述优先（防护被绕过/缺失）→ 未通过；否则提及正向特征词 → 通过；
	// 都未提及 → 未通过（保守：缺结果验证不得当作已可信结论）。
	verifyText := strings.ToLower(impact + " " + evidence + " " + rc)
	switch {
	case containsAny(verifyText, resultVerifyNegations):
		stages[2].Note = "结果验证未通过：报告称防护被绕过/缺失（无安全控制核查），不得当作可信结论"
	case containsAny(verifyText, resultVerifyMarkers):
		stages[2].Pass = true
	default:
		stages[2].Note = "缺结果验证：未提及安全控制核查（框架防护/安全封装/防护机制），应保守对待"
	}

	return stages
}

// looksLikeTriggerPoint 判定触发点文本是否能定位到代码/请求位置。
func looksLikeTriggerPoint(tp string) bool {
	if hasFileLine(tp) {
		return true
	}
	low := strings.ToLower(tp)
	return containsAny(low, triggerPointLocators)
}

// hasFileLine 判定文本是否含 "文件:行号" 形式（如 handler.go:42、path/to/file.go:123）。
func hasFileLine(s string) bool {
	for i := 1; i < len(s); i++ {
		if s[i] == ':' && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9' {
			// 冒号前应有一个「非分隔」字符（文件名/标识符），排除纯行号或孤立冒号。
			if s[i-1] != ' ' && s[i-1] != '\t' && s[i-1] != ':' {
				return true
			}
		}
	}
	return false
}

// hasSourceToSink 判定数据流文本是否给出 source->sink 路径。
// 显式 "->"（白泽约定的 source -> ... -> sink 写法）或同时出现 source 与 sink 词。
func hasSourceToSink(s string) bool {
	if strings.Contains(s, "->") {
		return true
	}
	low := strings.ToLower(s)
	return strings.Contains(low, "source") && strings.Contains(low, "sink")
}

// ApplyEvidenceChainGuard 应用三阶段链路分析的保守化决策（供 report_finding 准入守卫调用）。
// 返回调整后的 severity 与说明列表。
// 规则（确定性，只降不升，与 ModelEvidenceGrade 保守原则一致）：
//
//	阶段3「结果验证」未通过（未提及安全控制核查）且原 severity 为 high/critical →
//	  降为 medium 并追加保守说明（证据不足以称「已可信结论」）；
//	其余阶段缺失 → 仅追加说明（容忍黑盒/无源码场景，不硬性拒绝、不降级）。
func ApplyEvidenceChainGuard(severity string, stages []EvidenceChainStage) (string, []string) {
	var notes []string
	for _, st := range stages {
		if st.Note != "" {
			notes = append(notes, fmt.Sprintf("阶段%d（%s）：%s", st.Stage, st.Name, st.Note))
		}
	}
	if len(stages) >= 3 && !stages[2].Pass && (severity == "critical" || severity == "high") {
		severity = "medium"
		notes = append(notes, "缺结果验证，severity 已保守降为 medium；待补充框架防护/安全封装核查后再升级。")
	}
	return severity, notes
}
