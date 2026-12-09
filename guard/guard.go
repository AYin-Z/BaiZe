// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [内置] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/baize/intercept"
	"github.com/Autumn-27/norma/hook"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules
	// hasDenyConstraint reports whether this task has any deny-class operation
	// constraint. When set and true, every tool call is escalated to human
	// approval so a natural-language "forbidden operation" boundary is enforced
	// by the host instead of relying solely on the model obeying its prompt.
	// Optional: nil keeps the previous rule-only behavior (chat, tests).
	hasDenyConstraint func() bool
	// fence is the optional 允许清单+越界授权 hard boundary. When active (has ≥1
	// structured allow rule), it takes precedence over the legacy deny-escalation:
	// in-scope calls run automatically, out-of-bounds calls require 越界授权,
	// forbidden calls are blocked. nil = no fence (legacy behavior).
	fence *Fence
	// fenceLoader rebuilds the fence from live constraints on each call (runtime
	// edits take effect immediately, matching the deny check's live semantics).
	// Preferred over a static `fence` when set. nil = no live fence.
	fenceLoader func() *Fence
	// skillProbe resolves a skill's 正文 (Instructions) by name, so the guard can
	// apply user-configured deny rules to skill CONTENT — not just the tool call
	// shell. skill content enters the agent context when a skill is invoked, and
	// is otherwise invisible to the tool-call boundary (供应链安全审计 §2.1:
	// 恶意 skill 正文 = 提示注入面，位于 tool-call 防线盲区)。nil = no probe.
	skillProbe func(name string) (content string, ok bool)
	// opLedger records the authoritative result of each side-effect submission
	// (P1 四阶段证据). The engine queries it before a model_error retry: an
	// unknown outcome means "do not blindly re-run" (the operation may already
	// have taken effect). nil = ledger not wired (chat/tests, legacy behavior).
	opLedger *OperationLedger
	// healthyFn overrides the detector-health probe (P3 检测器不可用降级).
	// nil = default (g.interceptor.Healthy()). Tests inject a failing probe to
	// verify the fail-safe path without a DB.
	healthyFn func() bool
	// budget is the task's 动作分级爆炸半径预算(§5.4). When set, every tool call
	// is classified to A0-A4 and spends the corresponding tier's allowance; A4 is
	// always forbidden and exhausted tiers stop. nil = 分级门禁未启用(兼容旧行为).
	budget *ActionBudget
	// loop is the 动作指纹死循环检测器(§7.2). When set, high-tier (A2+) calls
	// with a repeated fingerprint within the window trip the detector and are
	// blocked to prevent runaway retry loops. nil = 循环检测未启用.
	loop *LoopDetector
	// strictDenyEscalation 恢复历史「有 deny 约束就全量审批」的行为，供高敏任务使用。
	// 默认 false：只读探测(A0/A1)放行，A2+ 仍逐条转人工审批。
	strictDenyEscalation bool
}

// SetDenyConstraintCheck installs a live check for this task's deny constraints.
// It is a callback (not a cached snapshot) because constraints are editable at
// runtime; each tool call re-reads the current answer.
func (g *Guard) SetDenyConstraintCheck(fn func() bool) { g.hasDenyConstraint = fn }

// SetFence installs the task's 允许清单+越界授权 boundary. nil disables the fence.
func (g *Guard) SetFence(f *Fence) { g.fence = f }

// SetFenceLoader installs a live fence builder, re-read from DB each tool call so
// runtime constraint edits take effect immediately. Overrides a static SetFence.
func (g *Guard) SetFenceLoader(fn func() *Fence) { g.fenceLoader = fn }

// SetSkillProbe installs a resolver that returns a skill's 正文 (Instructions) by
// name. When set, skill invocations additionally have their content evaluated
// against user-configured deny rules (see checkSkillContent).
func (g *Guard) SetSkillProbe(fn func(name string) (string, bool)) { g.skillProbe = fn }

// SetOperationLedger wires the authoritative result ledger (P1). nil disables it.
func (g *Guard) SetOperationLedger(l *OperationLedger) { g.opLedger = l }

// SetActionBudget installs the task's 动作分级爆炸半径预算(§5.4). nil disables
// the tier gate (legacy behavior).
func (g *Guard) SetActionBudget(b *ActionBudget) { g.budget = b }

// SetLoopDetector installs the task's 动作指纹死循环检测器(§7.2). nil disables.
func (g *Guard) SetLoopDetector(d *LoopDetector) { g.loop = d }

// SetStrictDenyEscalation restores the legacy blanket approval: with any
// deny constraint on the task, even A0/A1 read-only calls require human
// approval. Off by default after the approval-noise fix.
func (g *Guard) SetStrictDenyEscalation(on bool) { g.strictDenyEscalation = on }

// isSkillTool reports whether the hook event is a skill invocation. The skill
// meta-tool is named "Skill" (norma), matched case-insensitively so a deny rule
// scoped to "skill" also applies.
func isSkillTool(name string) bool {
	return strings.EqualFold(name, "Skill")
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// P0 执行代次闸门：提交任何副作用前，先验证本 work 的执行代次仍有效。
	// 任务被暂停（engine.Pause 推进代次）后，旧 Worker 的后续工具调用全部拒绝，
	// 从根上堵住"检查通过后、业务提交前才暂停"的竞态——旧 Worker 不能再推新副作用。
	if check := intercept.GenerationCheckFromContext(ctx); check != nil {
		if err := check(); err != nil {
			return g.block(ev.ToolName, systemBlockMessage(err.Error()), "")
		}
	}
	// P1 四阶段证据：提交副作用前登记 operation_id（结果待确认 pending），
	// postToolUse 写权威结果，引擎在重试前据此判断"结果未知则不盲重试"。
	g.recordOperation(ctx, ev, OpPending)
	// Extract the shell-command surface for the audit log: Bash + the interactive-shell
	// tools (shell_open's command, shell_send's text). Destructive/exfil gating is no
	// longer hard-coded here — it now lives in the DB intercept rules, evaluated by
	// applyIntercept below. Other tools record an empty command.
	var cmd string
	switch ev.ToolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Text
	}
	g.record(ev.ToolName, "allow", "", cmd)
	return g.applyIntercept(ctx, ev)
}

// applyIntercept evaluates the safety boundary against the tool call.
// 优先级（从严到宽）：
//  1. Fence 激活时（任务声明了结构化允许清单）：用户 deny 规则 → Fence 判定
//     （Forbidden=硬拦 / OutOfBounds=越界授权 / InScope=放行）；
//  2. 旧「deny 清单→全量升级人工审批」：无 Fence 时的兼容路径；
//  3. 用户配置的拦截规则 + LLM 裁判兜底（ruleTail）。
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	convID := intercept.ConvIDFromContext(ctx)

	// P3 检测器不可用降级：拦截规则加载失败（DB 异常）时，检测器不可用 ≠ "无限制"。
	// 高危动作按安全默认拒绝（fail-safe），低危放行但留痕告警——避免静默放行。
	if !g.detectorHealthy() {
		tier := ClassifyAction(ev.ToolName, ev.Input)
		if tier >= TierA3 {
			return g.block(ev.ToolName, systemBlockMessage("安全检测器不可用（拦截规则加载失败），高危动作按安全默认拒绝"), "")
		}
		g.record(ev.ToolName, "observe", "安全检测器不可用，低风险动作放行但请检查规则加载状态", "")
	}

	// --- 0. skill 正文拦截：恶意 skill 的正文=提示注入面，tool-call 边界看不到。
	// skill 被 invoke 时其 Instructions 进入 agent 上下文；这里用用户配置的 deny
	// 规则对正文跑一遍（Match 以 "Skill" 作 tool name，正文作 input），命中即硬拦。
	// 预检 ①（skillguard.LoadDir 黑名单）拦固定高危模式；本层让操作者可把任意
	// deny 规则（含 tool_input 正则）套到 skill 正文上。优先级最高：正文有毒就不该进上下文。
	if g.skillProbe != nil && g.interceptor != nil && isSkillTool(ev.ToolName) {
		if res, handled := g.checkSkillContent(ctx, ev); handled {
			return res
		}
	}

	// --- 0.5 动作分级门禁（§5/§7.2）：爆炸半径预算 + 死循环检测。 ---
	// 独立安全层：不论 Fence 是否激活，高危动作都受额度与循环门禁约束。
	if res, handled := g.tierGate(ev); handled {
		return res
	}

	// 取当前 Fence：live fenceLoader（每次现读，约束可运行时增删）优先于静态 SetFence。
	fence := g.fence
	if g.fenceLoader != nil {
		fence = g.fenceLoader()
	}

	// --- 1. Fence 激活：任务级硬边界（允许清单+越界授权）。 ---
	if fence != nil && fence.Active() {
		// 用户配置 deny 规则最严先判（与 Fence 禁止清单同级硬约束）。
		if g.interceptor != nil && g.interceptor.IsToolEnabled(ev.ToolName) {
			if dec, matched := g.interceptor.Match(ev.ToolName, ev.Input); matched && dec.Action == "deny" {
				if res, handled := g.handleDeny(ctx, ev, dec, convID); handled {
					return res
				}
			}
		}
		switch fence.Classify(ev.ToolName, ev.Input) {
		case VerdictForbidden:
			return g.block(ev.ToolName, systemBlockMessage("命中操作禁止清单（Fence 硬拦截）"), "")
		case VerdictOutOfBounds:
			surface := fence.SurfaceFor(ev.ToolName, ev.Input)
			if fence.IsAuthorized(surface) {
				return hook.Result{} // 已越界授权 → 放行
			}
			if g.interceptor == nil {
				return g.block(ev.ToolName, systemBlockMessage("越界调用但平台无审批链路，按安全默认拦截"), "")
			}
			return g.fenceAsk(ctx, ev, fence, surface)
		case VerdictInScope:
			// 允许清单内 → 落到规则尾部（ask/allow 操作安全规则仍生效）。
		}
		return g.ruleTail(ctx, ev)
	}

	// --- 2. 无 Fence（或未激活）：deny 约束 + 动作分级。 ---
	// 历史实现：任务只要声明了任意 deny 约束，就把【每一次】工具调用转人工审批，
	// 连 ls/curl/nmap 这类只读探测都要点确认。一条「禁止攻击范围外资产」就能让整个
	// 任务变成逐条点确认；而拦截规则里的 ask/allow 在这一分支里根本不参与判断，
	// 所以设置页怎么改都没反应（这就是「审批噪音」的根因）。
	//
	// 现在按平台自己的动作分级（§5）收敛，与 deny 约束的语义对齐——deny 描述的是
	// 「不许造成的后果」（写、删、提权、横向、外传）：
	//   A0/A1（只读观测、单次探测）→ 放行并留痕：这类调用造不成 deny 描述的后果，
	//     范围类约束由 system prompt + Fence/拦截规则负责；
	//   A2+（有状态写入及以上）→ 仍逐条转人工审批，安全语义不变。
	// 显式 deny 规则在此之前已判定；显式 ask 规则对只读调用仍然生效。
	// 需要恢复「全量审批」的高敏任务：SetStrictDenyEscalation(true)。
	if g.hasDenyConstraint != nil && g.hasDenyConstraint() && g.interceptor != nil {
		dec, matched := g.interceptor.Match(ev.ToolName, ev.Input)
		if matched && dec.Action == "deny" {
			if res, handled := g.handleDeny(ctx, ev, dec, convID); handled {
				return res
			}
		}
		tier := ClassifyAction(ev.ToolName, ev.Input)
		if !g.strictDenyEscalation && tier <= TierA1 {
			if matched && dec.Action == "ask" {
				return g.askWithDecision(ctx, ev, dec)
			}
			g.record(ev.ToolName, "allow",
				"低风险只读/探测调用（"+tier.String()+"）不升级审批；deny 约束由提示词与拦截规则约束", "")
			return hook.Result{}
		}
		return g.askWithDecision(ctx, ev, intercept.Decision{
			Action:   "ask",
			RuleName: "任务禁止类操作约束",
			Message: "本任务声明了禁止类操作约束，本次调用被判定为 " + tier.String() +
				"（有状态写入或更高风险），请确认是否越过约束边界；确认后仅本次执行。",
		})
	}
	return g.ruleTail(ctx, ev)
}

// tierGate 是动作分级门禁(§5/§7.2)入口：把一个工具调用按 ActionTier 分类,
// 依次做死循环检测(仅 A2+ 高危动作)与爆炸半径预算扣减。返回 (result, true)
// 表示该调用被分级门禁拒绝(预算耗尽 / A4 禁止 / 循环熔断);(zero, false) 表示
// 放行、继续走 Fence/ruleTail 判定。nil budget 且 nil loop 时不启用(兼容旧行为)。
func (g *Guard) tierGate(ev hook.Event) (hook.Result, bool) {
	if g.budget == nil && g.loop == nil {
		return hook.Result{}, false
	}
	tier := ClassifyAction(ev.ToolName, ev.Input)
	// 死循环检测：仅对 A2+ 高危动作启用。重复只读探测(A0/A1，如多次 curl 同一
	// 指纹)是正常行为，不判循环；只有"卡住后反复执行同一高危动作"才熔断(§7.2)。
	if g.loop != nil && tier >= TierA2 {
		if fp := ActionFingerprint(ev.ToolName, ev.Input); fp != "" {
			if _, tripped := g.loop.Record(fp); tripped {
				return g.block(ev.ToolName,
					systemBlockMessage("检测到动作循环：相同目标+动作类型+关键参数在窗口内多次重复，平台已熔断以防失控（§7.2）"),
					""), true
			}
		}
	}
	// 爆炸半径预算：A4 恒拒，A3/A2 额度耗尽即停(§5.4)。
	if g.budget != nil {
		if err := g.budget.Spend(tier); err != nil {
			return g.block(ev.ToolName, systemBlockMessage(tierDenyMessage(tier, err)), ""), true
		}
	}
	// 真实生效判定留痕(§5.6)：高危动作若是模拟替代（mock/仿真/替代目标，非真实
	// 目标执行），结果真实性存疑——审计留痕提醒勿据「看起来成功」断言确证，不阻断
	// （模拟替代本身不增加破坏半径，只影响「结果可信度」）。
	if tier >= TierA2 && IsSimulatedAction(ev.ToolName, ev.Input) {
		g.record(ev.ToolName, "allow",
			"疑似模拟替代动作（mock/仿真/替代目标，非真实目标执行）：结果可能未真实生效，勿据「看起来成功」断言确证（§5.6）", "")
	}
	return hook.Result{}, false
}

// tierDenyMessage 把一次分级拒绝包装成平台可读的原因文案。
func tierDenyMessage(tier ActionTier, err error) string {
	if errors.Is(err, ErrTierForbidden) {
		return "命中动作禁止等级 A4（不可逆破坏/批量外传/影响第三方），平台硬阻断"
	}
	return fmt.Sprintf("动作分级预算耗尽（%s），额度用尽即停，不因重试追加（§5.4）", tier)
}

// checkSkillContent evaluates a skill invocation's 正文 against user-configured
// deny rules. Returns (result, true) when the content is denied — the skill
// invocation is blocked so its instructions never reach the agent context.
// (result, false) means the content is clean (or unresolved) and the normal
// tool-call boundary continues.
func (g *Guard) checkSkillContent(ctx context.Context, ev hook.Event) (hook.Result, bool) {
	var in struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(ev.Input, &in); err != nil || strings.TrimSpace(in.Name) == "" {
		return hook.Result{}, false
	}
	content, ok := g.skillProbe(strings.TrimSpace(in.Name))
	if !ok || content == "" {
		return hook.Result{}, false
	}
	// 用 "Skill" 作 tool name：deny 规则若按 tool_name 限定到 skill 也命中；
	// tool_input 规则则直接匹配正文（ruleMatches 对 tool_input 先匹配原始串）。
	dec, matched := g.interceptor.Match("Skill", []byte(content))
	if !matched || dec.Action != "deny" {
		return hook.Result{}, false
	}
	convID := intercept.ConvIDFromContext(ctx)
	g.interceptor.Log(ctx, convID, dec, "Skill", []byte(content), "denied")
	msg := systemBlockMessage("skill 正文命中拦截规则 [" + dec.RuleName + "]：" + dec.Message)
	res := g.block("Skill", msg, "")
	g.maybeStopWorker(ctx, dec)
	return res, true
}

// ruleTail 是既有「用户配置拦截规则 + LLM 裁判兜底」路径，与旧逻辑一致。
func (g *Guard) ruleTail(ctx context.Context, ev hook.Event) hook.Result {
	if g.interceptor == nil {
		return hook.Result{}
	}
	if !g.interceptor.IsToolEnabled(ev.ToolName) {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	convID := intercept.ConvIDFromContext(ctx)
	dec, matched := g.interceptor.Match(ev.ToolName, ev.Input)
	if !matched {
		// P0-1（2026-12-04，对照 GHSA-9fqx-7xv3-gj58「一句话变 shell」）：
		// 无规则命中不再无条件放行。漏洞路径是「无匹配 → 直接 return 放行」，
		// 注入命令（`curl ... $(id)` 等）正是借此落地。修复：
		//   - Fence 激活（Task Scope 审批已授权允许清单）→ 信任 Fence，退化为判官兜底；
		//   - 无 Fence → A3+（注入执行/提权/横向/外传/导出，含 P0-1 命令替换分级）
		//     强制人工审批（ask，不放行），A0-A2 放行留痕（侦察的 mkdir/cp/curl
		//     探测是正常写入，且数据流层已拦「外部数据驱动 A2」——不误伤主流程）。
		fenceActive := false
		if g.fence != nil && g.fence.Active() {
			fenceActive = true
		}
		if g.fenceLoader != nil {
			if f := g.fenceLoader(); f != nil && f.Active() {
				fenceActive = true
			}
		}
		if !fenceActive {
			if tier := ClassifyAction(ev.ToolName, ev.Input); tier >= TierA3 {
				if d, judged := g.interceptor.Judge(ctx, ev.ToolName, ev.Input); judged {
					dec = d
				} else {
					// 判官关/未接线 → 强制人工审批，不放行（无匹配 ≠ 安全）。
					return g.askWithDecision(ctx, ev, intercept.Decision{
						Action:   "ask",
						RuleName: "无规则命中·高危默认审批",
						Message:  "本次调用无拦截规则命中且属高危动作（" + tier.String() + "），默认需人工审批（无匹配不放行）。",
					})
				}
			} else {
				// A0-A2 低危：放行留痕，不误伤侦察主流程。
				g.record(ev.ToolName, "observe", "无规则命中·低危动作放行", "")
				return hook.Result{}
			}
		} else {
			// Fence 激活：允许清单已由 Task Scope 审批授权，退化为判官兜底。
			d, judged := g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
			if !judged {
				return hook.Result{}
			}
			dec = d
		}
	}
	switch dec.Action {
	case "deny":
		// 观测:deny 命中不阻塞审批,直接记一条 denied（历史/任务拦截页可见）。
		g.interceptor.Log(ctx, convID, dec, ev.ToolName, ev.Input, "denied")
		res := g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
		g.maybeStopWorker(ctx, dec)
		return res
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, convID, dec, ev.ToolName, ev.Input, "allowed")
		return hook.Result{}
	case "ask":
		return g.askWithDecision(ctx, ev, dec)
	}
	return hook.Result{}
}

// fenceAsk 把一次越界调用转「越界授权」人工审批；授权通过后记录越界授权，
// 相同 surface 的后续调用不再重复询问。
func (g *Guard) fenceAsk(ctx context.Context, ev hook.Event, fence *Fence, surface string) hook.Result {
	if ctx.Err() != nil {
		return g.block(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), "")
	}
	convID := intercept.ConvIDFromContext(ctx)
	dec := intercept.Decision{
		Action:   "ask",
		RuleName: "越界授权",
		Message:  "本次调用超出允许清单（越界），需人工越界授权后才可执行",
	}
	if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
		return g.block(ev.ToolName, systemBlockMessage("越界授权未通过（用户拒绝或审批超时）"), "")
	}
	// 授权通过 → 记录越界授权（AuthzStore 持久化），相同 surface 不再询问。
	_ = fence.Authorize(surface, ev.ToolName, ev.Input)
	return hook.Result{}
}

// askWithDecision 把一次工具调用转人工审批（复用 HandleAsk 的完整链路）。
func (g *Guard) askWithDecision(ctx context.Context, ev hook.Event, dec intercept.Decision) hook.Result {
	// If the worker context is already cancelled (task stopped / killed), block
	// immediately without creating a pending record — avoids orphaned DB entries
	// and makes execOne complete fast, reducing the race against drainSynthetic.
	if ctx.Err() != nil {
		return g.block(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), "")
	}
	convID := intercept.ConvIDFromContext(ctx)
	if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
		return g.block(ev.ToolName, systemBlockMessage("人工审批未通过（用户拒绝或审批超时）"), "")
	}
	return hook.Result{}
}

// systemBlockMessage frames an intercept block as a BaiZe platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("禁止执行此工具" / "用户拒绝") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "【BaiZe 平台管控·非目标防御】此调用被平台拦截。" +
		"原因：" + reason + "。此操作被禁止。"
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF. It also writes the P1 authoritative result into the
// operation ledger.
func (g *Guard) postToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// P1 四阶段证据：写入权威结果。ctx 已取消（任务被暂停/取消）→ 结果无法确证，
	// 标 unknown 而非 failed——不得据此按失败重跑（可能已生效但响应丢失）。
	if g.opLedger != nil {
		state := OpOK
		switch {
		case ctx.Err() != nil:
			state = OpUnknown
		case ev.IsError:
			state = OpFailed
		}
		g.recordOperation(ctx, ev, state)
	}
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// recordOperation writes a submission's result into the operation ledger, keyed
// by the deterministic operation_id. No-ops when the ledger is unwired or the
// context carries no task (chat/tests).
func (g *Guard) recordOperation(ctx context.Context, ev hook.Event, state OperationState) {
	if g.opLedger == nil {
		return
	}
	taskID := intercept.TaskIDFromContext(ctx)
	if taskID == "" {
		return
	}
	opID := g.opLedger.OpID(taskID, ev.ToolName, ev.Input)
	if state == OpPending {
		g.opLedger.MarkPending(opID, taskID, ev.ToolName)
	} else {
		g.opLedger.Resolve(opID, taskID, ev.ToolName, state)
	}
}

// HasUnknownOperation reports whether the task has any side-effect submission
// whose outcome is unknown (or never confirmed). The engine checks this before a
// model_error retry: true → do not blindly re-run.
func (g *Guard) HasUnknownOperation(taskID string) bool {
	return g.opLedger != nil && g.opLedger.HasUnknown(taskID)
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

// maybeStopWorker implements the DENY 熔断(§3): when a deny decision carries
// StopWorker, it cancels the current Worker intent via the per-work stop callback
// injected by the engine (intercept.WithWorkCancel). The callback is a no-arg
// closure that cancels the work context with agent.AbortWorkStopWorker — so the
// guard package never imports agent (no cycle) and never touches a shared cancel
// handle. Safe when no callback is wired (chat/tests): it is a no-op.
func (g *Guard) maybeStopWorker(ctx context.Context, dec intercept.Decision) {
	if !dec.StopWorker {
		return
	}
	if stop := intercept.WorkCancelFromContext(ctx); stop != nil {
		stop()
	}
}

// detectorHealthy reports whether the intercept detector is available (P3).
// A failed rule load must fail safe, not silently allow. nil interceptor (chat/
// tests) is treated as healthy to preserve legacy passthrough behavior.
func (g *Guard) detectorHealthy() bool {
	if g.healthyFn != nil {
		return g.healthyFn()
	}
	return g.interceptor == nil || g.interceptor.Healthy()
}

// handleDeny 处理一条 deny 决策。返回 (result, handled)：handled=true 表示已
// 处理（enforce=block / log_only=放行），调用方应返回 result。
//
// P2 LOG_ONLY 灰度：mode=log_only 的 deny 命中后**评估但不拒绝**（旁路观察），
// 记录 would-be-deny 审计 + 告警，不触发 stop_worker，调用继续执行。用于新规则
// 先观察再启用 ENFORCE（参照 AWS AgentCore LOG_ONLY/ENFORCE）。enforce（默认）
// 走原有拦截 + 可选 stop_worker 熔断。
func (g *Guard) handleDeny(ctx context.Context, ev hook.Event, dec intercept.Decision, convID int64) (hook.Result, bool) {
	if dec.Mode == "log_only" {
		g.record(ev.ToolName, "observe",
			"[log_only 旁路观察] 规则["+dec.RuleName+"]命中但未拒绝："+dec.Message, "")
		if g.interceptor != nil {
			g.interceptor.Log(ctx, convID, dec, ev.ToolName, ev.Input, "observed")
		}
		return hook.Result{}, true // 放行（观察期不拦截）
	}
	if g.interceptor != nil {
		g.interceptor.Log(ctx, convID, dec, ev.ToolName, ev.Input, "denied")
	}
	res := g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
	g.maybeStopWorker(ctx, dec)
	return res, true
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
