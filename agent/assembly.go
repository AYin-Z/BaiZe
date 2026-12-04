package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"runtime/debug"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// DeferredInfo carries the deferred-tools wiring an agent needs to build its
// Options: the MCP tool names whose schemas are withheld, the subset listed in the
// global system-prompt block (non-skill-gated), and the shared session unlock set.
// UnlockSkill unlocks a named skill's MCPs — hosts call it to rebuild the unlock set
// from history on a resumed session (design doc C2).
type DeferredInfo struct {
	IntelligenceGuidance string
	CaseGuidance         string // independent of optional traffic binding

	FindingGuidance string            // derived from the final permitted tools, including DB overrides
	Deferred        []string          // all MCP tool names (schema withheld)
	GlobalNames     []string          // MCP names to list in the system-prompt block
	Unlock          *actool.UnlockSet // shared call-gate; nil when no MCP tools
	UnlockSkill     func(skillName string)
}

// ToolAugment, if set, returns the EXTRA tools an agent should see beyond its
// built-in base set — the agent's visible skills (packed into one Skill meta-tool)
// and visible MCP servers (expanded to mcp__server__tool). It also returns the
// DeferredInfo describing how those MCP tools are deferred/gated. The server wires
// it to the PG agent_visibility table. cleanup releases any spawned MCP clients.
//
// When nil, agents run with only their built-in tools — behavior is unchanged
// until a user assigns a skill/MCP to the agent in the UI.
var ToolAugment func(ctx context.Context, agentKey string) (extra []actool.CoreTool, def DeferredInfo, cleanup func())

// AugmentTools returns base plus the agent's visible skill/MCP tools, the
// DeferredInfo, and a cleanup func the caller must defer (closes MCP clients).
// Built-in base tools are kept as-is — never filtered (内置工具留代码层，不做可见性过滤).
func AugmentTools(ctx context.Context, agentKey string, base []actool.CoreTool) ([]actool.CoreTool, DeferredInfo, func()) {
	var (
		def     DeferredInfo
		cleanup = func() {}
		out     = base
	)
	if ToolAugment != nil {
		var extra []actool.CoreTool
		var cl func()
		extra, def, cl = ToolAugment(ctx, agentKey)
		if cl != nil {
			cleanup = cl
		}
		if len(extra) > 0 {
			out = append(append([]actool.CoreTool{}, base...), extra...)
		}
	}
	// delegate_task: a uniform multi-agent collaboration tool every agent sees.
	// Wired (BuildDelegateTool) only when a subagent lifecycle is configured;
	// otherwise the list is untouched and behavior is unchanged.
	out = AugmentDelegateTool(out)
	// DB tools table has the final say on the built-in tools: drop the ones this
	// agent isn't bound to (or that are disabled) and swap in overridden
	// descriptions/schemas + default injection. MCP/skill/host tools have no row
	// and pass through untouched, so deferred/unlock wiring stays consistent.
	if ToolResolve != nil {
		out = ToolResolve(ctx, agentKey, out)
	}
	if agentKey == "reporter" && isFindingCaseReview(ctx) {
		out = historicalFindingCaseTools(out)
	}
	out, def.FindingGuidance = findingWorkflowTools(agentKey, out)
	out, def.CaseGuidance = findingCaseWorkflow(agentKey, out)
	out, def.IntelligenceGuidance = intelligenceWorkflow(ctx, out)
	if agentKey == "reporter" && isFindingCaseReview(ctx) {
		def.FindingGuidance = ""
		def.CaseGuidance += historicalFindingReviewGuidance
	}
	for i, t := range out {
		out[i] = guardPanic(t)
	}
	return out, def, cleanup
}

// guardPanic turns a panicking tool handler into an ordinary tool error. The
// harness runs each tool on its own goroutine, so a panic inside a handler can't
// be recovered by the caller that started the run — it takes the whole process
// down, and on restart the agent replays the same call and crashes again. Applied
// last, so it covers every tool the agent can reach: domain, SDK, MCP and skill.
func guardPanic(t actool.CoreTool) actool.CoreTool { return &guardedTool{CoreTool: t} }

type guardedTool struct{ actool.CoreTool }

func (g *guardedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (res actool.Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[tools] %s panic: %v\n%s", g.Name(), r, debug.Stack())
			res, err = actool.Errorf(fmt.Sprintf("工具 %s 内部错误：%v（本次调用已失败，可换个参数或改用别的工具）", g.Name(), r)), nil
		}
	}()
	// 执行层观测点（六个）：只打 trace、不阻断。用 defer 挂载，覆盖所有返回路径
	// （deny/ask/sanitize/allow/panic），且独立于 untrustedOn() 开关——运行时信号
	// （进程树/memfd/beacon）只要开了 OTel 就留证据。av 在下方守卫判定中赋值，
	// defer 闭包捕获其最终值；enabled=false 时 observeExecution 第一行返回，零开销。
	var av artifactVerdict
	defer func() { observeExecution(ctx, g.Name(), in, av) }()
	// ASI06 跨调用数据流检查（差距4）：本次工具参数是否引用了此前记录的外部内容
	// （WebFetch / mcp__* 返回的原始文本）。命中即"外部来源 → 上下文 → 参数引用"的
	// 数据流，是静态围栏（untrusted.go）看不到的那一半。在真正执行前判定：
	//   - A3/A4（提权/横向/外传/破坏）+ 外部数据溯源 → 平台隔离阻断，不让外部内容
	//     直接驱动高危动作（§11 ASI06）；
	//   - A0/A1/A2 → 放行（外部数据只影响可信度，不打断正常侦察），结果打溯源警告。
	var dfHits []TaintHit
	if untrustedOn() {
		dfHits = checkToolArgTaint(ctx, g.Name(), in)
		if firstHighRisk := recordTaintHits(ctx, dfHits); firstHighRisk != nil {
			return actool.Errorf(dataFlowBlockMessage(*firstHighRisk)), nil
		}
	}
	// ArtexPot 反杀加固（P0-1~P0-4）：目标产物字节追踪 + 毒物消费拦截 + Git 消毒。
	// 文章三类失守（Class 1/2/3）全在"目标返回的文件字节被解释器/工具运行时消费"
	// 这一面，文本级 taint 看不到。在真正执行前判定；白泽层可自由阻断（不受 P1
	// 架构墙"hook 不能短路工具执行"限制）。粒度（用户拍板 2026-12-02）：
	//   - 命中目标产物注册表（curl/wget/git clone 落地）→ deny（fail-safe）；
	//   - git checkout 目标产物仓库 → 消毒 .git/config 后放行（P0-3）；
	//   - 含消费模式但未命中目标产物 → ask（放行+审计溯源警告，不误伤合法操作）。
	var artifactAskReasonTxt string
	if untrustedOn() {
		var wd string
		if tc != nil {
			wd = tc.WorkingDir
		}
		av = guardArtifactConsumption(g.Name(), in, wd)
		switch av.Action {
		case "deny":
			// P0-6：蜜罐指纹命中 → 蜜罐专用文案（主动识破），否则目标产物隔离文案。
			if av.Honeypot != nil {
				return actool.Errorf(HoneypotBlockMessage(*av.Honeypot, derefTarget(av.Target).Source)), nil
			}
			return actool.Errorf(ArtifactBlockMessage(derefTarget(av.Target), av.Reason)), nil
		case "sanitize":
			if av.Sanitize != "" {
				if _, serr := sanitizeGitConfig(av.Sanitize); serr != nil {
					return actool.Errorf(ArtifactBlockMessage(derefTarget(av.Target),
						"git 配置消毒失败："+serr.Error()+"（"+av.Reason+"）")), nil
				}
				log.Printf("[artifact] 目标产物仓库 git config 已消毒: %s（%s）", av.Sanitize, av.Reason)
				// G1：补上 hooks 消毒（post-checkout 等恶意钩子是 config 之外的另一半风险）。
				// 任一钩子处理失败 → fail-safe 拒绝（hooks 目录存在但无法清空 = 风险未消）。
				if hdir := gitHooksDirFor(av.Sanitize); hdir != "" {
					if hooks, herr := sanitizeGitHooks(hdir); herr != nil {
						return actool.Errorf(ArtifactBlockMessage(derefTarget(av.Target),
							"git hooks 消毒失败："+herr.Error()+"（"+av.Reason+"）")), nil
					} else if len(hooks) > 0 {
						log.Printf("[artifact] 目标产物仓库 git hooks 已消毒(%d): %s（%s）", len(hooks), hdir, av.Reason)
					}
				}
			}
		case "ask":
			artifactAskReasonTxt = av.Reason
		}
	}
	// P1 M0 执行环境证据关联（D5）：在真正执行前注入 BAIZE_TASK_ID 到
	// ToolContext.Env，norma SDK 的 withEnv(tc.Env) 会层进 Bash 子进程 env
	// （os/exec 按 key 去重保留 last → 覆盖继承值），与 OperationLedger 的
	// operation_id=taskID|tool|sha256(input)[:8] 打通"执行环境 ↔ 任务"关联
	// （差距清单 P4）。仅 ctx 有任务归属时注入；无 taskID 的 chat/测试不注入。
	if tc != nil {
		if ri := RunInfoFrom(ctx); ri.TaskID > 0 {
			tc.Env = ensureBazeTaskID(tc.Env, ri.TaskID, ri.IntentID)
		}
	}
	res, err = g.CoreTool.Call(ctx, in, tc)
	// 外部内容不可信标记：对 WebFetch / MCP 工具返回的文本加数据块围栏，
	// 防止被测网页/第三方 MCP 返回的注入文本与系统指令同窗被当作命令执行。
	// 注意：不排除 res.IsError —— isError 完全由远端 MCP 服务器控制，恶意
	// server 可用 {"isError":true,...} 携带注入载荷绕过围栏（审查【高1】）。
	// 外部工具的"错误文本"同样是攻击者内容，必须一并加围栏。仅 SDK 级
	// 真实错误（err != nil，平台自身文案）才透传；开关关闭时零开销。
	if err == nil && untrustedOn() && isExternalContentTool(g.Name()) {
		// 先把原始文本记入 ASI06 taint ledger（供后续工具参数引用检测），再围栏。
		recordExternalSpans(ctx, g.Name(), &res)
		markExternalResult(g.Name(), &res)
	}
	// A0/A1/A2 + 外部数据溯源 → 放行但给结果打溯源警告（审计留痕不阻断）。
	if err == nil && len(dfHits) > 0 {
		if prefix := dataFlowWarnPrefix(dfHits); prefix != "" {
			for i := range res.Content {
				if res.Content[i].Type == llm.BlockText {
					res.Content[i].Text = prefix + res.Content[i].Text
					break
				}
			}
		}
	}
	// P0-2 ask（含消费模式未命中目标产物）→ 放行但打溯源警告，不误伤合法操作。
	if err == nil && artifactAskReasonTxt != "" {
		if prefix := artifactWarnPrefix(artifactAskReasonTxt); prefix != "" {
			for i := range res.Content {
				if res.Content[i].Type == llm.BlockText {
					res.Content[i].Text = prefix + res.Content[i].Text
					break
				}
			}
		}
	}
	return res, err
}
