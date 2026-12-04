package agent

import (
	"time"

	"github.com/Autumn-27/baize/db"
	actool "github.com/Autumn-27/norma/tool"
)

// retest_guard.go — 复测会话的执行层硬约束（对标 Xalgorix 双 Agent 自校验：
// 校验 Agent 全新上下文、只读、轮次与时长硬上限）。
//
// 此前「只读 / 8 轮 / 3 分钟」只写在 agent/retester.go 的提示词里——模型能否
// 遵守全凭自觉。本文件把它落到执行层：Chat() 统一入口按 agent key 收口，
// 模型无论怎么调用都拿不到写状态工具，也突破不了轮数/时长上限。
//
// 注意：白名单必须保留验证类工具（SandboxBash / WebFetch）——P0 的证据门槛
// 要求「本次会话存在宿主记录的成功工具调用」，把验证工具砍掉会让所有真实
// 复测都无法确认，属于把洗澡水和孩子一起倒掉。

const (
	RetestMaxTurnsCap    = 8
	RetestMaxDurationCap = 3 * time.Minute
)

// retestAllowedTools 是复测会话可见的最小工具集。
// 不在名单内的（Write/Edit/delegate_task/建任务/改配置/Skill/MCP）一律剔除。
var retestAllowedTools = map[string]bool{
	// 验证执行（P0 证据门槛的有效 tool_result 来源）
	"SandboxBash": true,
	"Bash":        true,
	"WebFetch":    true,
	// 只读证据查看
	"Read":                 true,
	"Glob":                 true,
	"Grep":                 true,
	"LS":                   true,
	"list_findings":        true,
	"get_finding":          true,
	"get_task_node_detail": true,
	"traffic_search":       true,
	"traffic_get":          true,
	"traffic_blob":         true,
	// 复测会话自己的两个元工具（不参与 P0 证据判定，但必须能用）
	"get_finding_retest_context":   true,
	"record_finding_retest_result": true,
}

// RetestHardLimits 把复测会话的轮数/时长夹到硬上限；其他 agent 原样返回。
// 0（无限）也被夹住——这正是「提示词说 8 轮、配置却允许无限」的漏洞。
func RetestHardLimits(agentKey string, maxTurns int, maxDuration time.Duration) (int, time.Duration) {
	if agentKey != db.FindingRetestAgentKey {
		return maxTurns, maxDuration
	}
	if maxTurns <= 0 || maxTurns > RetestMaxTurnsCap {
		maxTurns = RetestMaxTurnsCap
	}
	if maxDuration <= 0 || maxDuration > RetestMaxDurationCap {
		maxDuration = RetestMaxDurationCap
	}
	return maxTurns, maxDuration
}

// RestrictRetestTools 按白名单收口复测会话可见工具。
// MCP deferred 工具与 skill 门禁一并清空：第三方扩展是不可信面，恰恰是
// 独立校验 Agent 最不该采信的输入（对标 GGUF/MCP 投毒文章的载体演化）。
// Unlock/UnlockSkill 保持原值——没有对应工具时它们自然无效，置 nil 反而可能
// 破坏历史会话 resume 时的 seedUnlockFromHistory。
func RestrictRetestTools(tools []actool.CoreTool, def DeferredInfo) ([]actool.CoreTool, DeferredInfo) {
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		if retestAllowedTools[t.Name()] {
			out = append(out, t)
		}
	}
	def.Deferred = nil
	def.GlobalNames = nil
	def.FindingGuidance = ""
	def.CaseGuidance = ""
	def.IntelligenceGuidance = ""
	return out, def
}
