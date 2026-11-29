package agent

import (
	"context"
	"log"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// ============================================================================
// 差距5 · 意图漂移（工具名不在注册表）
//
// SDK 对【模型产生的每一个 tool_use】都发 KindToolUse 事件——不查注册表
// （harness/query.go 在 finalizeTool/completeAndExecute 里基于模型返回的原始
// block emit，之后才由 execOne 调 l.in.Tools.Get(name)）。因此当模型意图调用
// 一个【不存在的工具】时，KindToolUse 仍会带着这个工具名出现，随后 SDK 才在
// execOne 返回 "Error: unknown tool %q"（harness/tools.go）。
//
// 模型坚持调用不存在的工具 = 意图漂移 / 工具幻觉信号（差距5）。静态围栏、
// guardedTool.Call、Pre/PostToolUse hook 都感知不到它（它们只对已注册工具触发），
// 唯一能看到的通道就是事件流里的 KindToolUse。本文件补上这一层：
//
//  1. knownToolNames：本 run 的【已知工具名集合】= opts.Tools ∪ opts.DeferredTools
//     ∪ SDK 注入内置工具（agentcore.NewSession 自动挂的 TodoWrite/TaskOutput/
//     RecallMemory/ExecuteExtraTool/WebFetch/…，它们不在 opts.Tools 里，若不并入
//     会被误判成"不存在的工具"造成假阳性刷屏）。
//  2. recordIntentDrift：KindToolUse 时若 name ∉ known → 记录一条意图漂移命中，
//     并累计本 run 内该名的出现次数。
//  3. 响应：单次 = 审计留痕（不阻断，SDK 自己会回 unknown tool 错误给模型）；
//     同 run 内同一名 ≥driftRepeatAlert 次 = 顽固意图漂移，升级为警告信号。
//
// 全部确定性、非 LLM；ledger 按 run（RunInfo）隔离，避免跨会话串扰。
// ============================================================================

// IntentDriftHit 记录一次"模型意图调用不存在工具"的命中。
type IntentDriftHit struct {
	Seq    int64  `json:"seq"`
	Tool   string `json:"tool"`    // 模型意图调用的工具名（不在注册表）
	ArgKey string `json:"arg_key"` // 参数摘要（首行，用于事后归因）
	Count  int    `json:"count"`   // 本 run 内该名的累计出现次数
	RunKey string `json:"run_key"` // 按 run 隔离的 ledger 键
	At     string `json:"at"`      // 命中时间（RFC3339）
	Alert  bool   `json:"alert"`   // 是否已升级为顽固意图漂移警告
}

// intentLedger 是单个 run 的意图漂移记录。
type intentLedger struct {
	hits   []IntentDriftHit
	counts map[string]int // 工具名 -> 本 run 内累计次数
	next   int64
}

const (
	maxDriftPerRun   = 128 // 每 run 最多保留的漂移命中（有界，防刷屏）
	driftRepeatAlert = 3   // 同 run 内同一 unknown 名出现 ≥3 次 → 顽固意图漂移
)

var (
	idMu     sync.Mutex
	idLedger = map[string]*intentLedger{}
)

// sdkInjectedTools 是 SDK 在 agentcore.NewSession 里自动注入的内置工具名。
// 它们不在 opts.Tools 里（host 只传自己的），但模型可以调用，必须并入已知集合
// 否则会被误判为"不存在的工具"。来源：norma@v0.4.3 agentcore.go 注入逻辑 +
// tool.DefaultTools()。若 SDK 升级新增内置工具，需在此补充（见测试断言）。
var sdkInjectedTools = map[string]bool{
	// tool.DefaultTools()
	"Read": true, "Write": true, "Edit": true, "MultiEdit": true, "LS": true,
	"Glob": true, "Grep": true, "Bash": true, "sleep": true,
	// agentcore.NewSession 按 Option 注入
	"WebFetch": true, "web_search": true, "TodoWrite": true, "AskUserQuestion": true,
	"TaskOutput": true, "TaskStop": true, "TaskList": true, "Monitor": true,
	"RecallMemory": true, "RecordMemory": true, "Skill": true,
	"EnterPlanMode": true, "ExitPlanMode": true,
	"SearchExtraTools": true, "ExecuteExtraTool": true,
}

// knownToolNames 计算本 run 的已知工具名集合。
// 参数 tools 为 host 传给 SDK 的工具（opts.Tools），deferred 为扣留 schema 的
// 延迟工具（opts.DeferredTools，模型可通过 ExecuteExtraTool 调用）。
func knownToolNames(tools []actool.CoreTool, deferred []string) map[string]bool {
	set := make(map[string]bool, len(tools)+len(deferred)+len(sdkInjectedTools))
	for _, t := range tools {
		set[t.Name()] = true
	}
	for _, d := range deferred {
		set[d] = true
	}
	for n := range sdkInjectedTools {
		set[n] = true
	}
	return set
}

// isUnknownTool 判定工具名是否不在已知集合（nil 集合 = 检测关闭）。
func isUnknownTool(known map[string]bool, name string) bool {
	if len(known) == 0 {
		return false
	}
	return !known[name]
}

// recordIntentDrift 记录一次意图漂移命中。若 name 在已知集合或检测关闭，返回
// (zero, false)。返回的 IntentDriftHit 带 Count（本 run 累计）与 Alert（是否
// 已 ≥driftRepeatAlert 次，升级为顽固漂移）。全程确定性、非 LLM。
func recordIntentDrift(ctx context.Context, known map[string]bool, name, argPreview string) (IntentDriftHit, bool) {
	if !isUnknownTool(known, name) {
		return IntentDriftHit{}, false
	}
	key := runKey(ctx)
	idMu.Lock()
	l := idLedger[key]
	if l == nil {
		l = &intentLedger{counts: map[string]int{}}
		idLedger[key] = l
	}
	l.counts[name]++
	cnt := l.counts[name]
	hit := IntentDriftHit{
		Seq:    l.next,
		Tool:   name,
		ArgKey: argPreview,
		Count:  cnt,
		RunKey: key,
		At:     time.Now().Format(time.RFC3339),
		Alert:  cnt >= driftRepeatAlert,
	}
	l.next++
	l.hits = append(l.hits, hit)
	if len(l.hits) > maxDriftPerRun {
		l.hits = l.hits[len(l.hits)-maxDriftPerRun:]
	}
	idMu.Unlock()

	log.Printf("[intent-drift] 意图漂移(工具名不在注册表): tool=%q 参数=%.120q run=%s count=%d alert=%v",
		name, argPreview, key, cnt, hit.Alert)
	return hit, hit.Alert
}

// IntentDriftRecentHits 返回最近记录到的意图漂移命中（按 run 汇总，最新在前）。
// 供服务端 / 观测层查询，与 DataFlowRecentHits 同一风格。上限 maxDriftPerRun×运行数。
func IntentDriftRecentHits(limit int) []IntentDriftHit {
	idMu.Lock()
	defer idMu.Unlock()
	var out []IntentDriftHit
	for _, l := range idLedger {
		out = append(out, l.hits...)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// resetIntentDriftForTest 清空 ledger（测试隔离）。
func resetIntentDriftForTest() {
	idMu.Lock()
	defer idMu.Unlock()
	idLedger = map[string]*intentLedger{}
}
