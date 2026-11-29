package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/baize/agent"
	"github.com/Autumn-27/baize/db"
	"github.com/Autumn-27/baize/traffic"
	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"
)

// wireAgentAugment connects the PG agent_visibility table into the agent runtime:
// an agent's visible skills are loaded from the filesystem and packed into one
// Skill meta-tool; its visible stdio MCP servers are spawned and expanded to
// mcp__server__tool. skillDir is the root directory of all skill subdirectories.
// hostTools, if set, returns runtime host tools (currently the traffic tools when
// capture is on) to add to EVERY agent's base list — the DB tools table then
// filters them per-agent binding. Empty/nil → no host tools this run (capture off).
func wireAgentAugment(pg *db.DB, skillDir string, hostTools func() ([]actool.CoreTool, map[string][]string)) {
	agent.ToolAugment = func(ctx context.Context, agentKey string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		a, err := pg.GetAgentByKey(agentKey)
		if err != nil || a == nil {
			return nil, agent.DeferredInfo{}, nil
		}
		var extra []actool.CoreTool

		// --- skills: load visible skills into reg (used for the Skill meta-tool
		// and to know which MCP servers are skill-gated). ---
		var reg *skill.Registry
		if names, _ := pg.AgentSkillNames(a.ID); len(names) > 0 {
			nameSet := make(map[string]bool, len(names))
			for _, n := range names {
				nameSet[n] = true
			}
			if allReg, err := skill.LoadDir(skillDir); err == nil && allReg != nil {
				reg = skill.NewRegistry()
				for _, s := range allReg.List() {
					// match by directory name (Base of Dir), not by skill display Name
					if s.Dir != "" && nameSet[filepath.Base(s.Dir)] {
						// --- 溯源 hash 校验（供应链安全审计 §2.5）---
						// 加载时重算 skill 的 tree-hash 与 provenance.json 比对：
						// mismatch（内容变了）→ 判定篡改/漂移 → 隔离 + 落审计；
						// missing/error → 无法溯源，仅告警不阻断（fail-open）。
						pv := CheckSkillProvenance(skillDir, filepath.Base(s.Dir))
						switch pv.Status {
						case provMismatch:
							logSkillProvenance(s.Name, pv)
							_ = pg.InsertMCPSecurityEvent(db.MCPSecurityEvent{
								Kind: "skill-tamper", ServerName: s.Name,
								ToolName: "provenance", Detail: pv.Detail,
							})
							continue
						case provMissing, provError:
							logSkillProvenance(s.Name, pv)
							_ = pg.InsertMCPSecurityEvent(db.MCPSecurityEvent{
								Kind: "skill-provenance-warn", ServerName: s.Name,
								ToolName: "provenance", Detail: pv.Detail,
							})
						}
						// --- 静态检测缓存（图2「已确认安全则不进行检测」）---
						// 溯源 OK 且上次已扫描（clean 或 warned）→ 跳过重扫。clean =
						// 确认安全；warned = 已检测待人工确认（审计事件已落一次，
						// 避免大库每加载重复告警）。重钉/重装清空 verdict 触发重扫。
						if pv.Status == provOK {
							if v, err := ProvenanceScanVerdict(skillDir, filepath.Base(s.Dir)); err == nil && v != "" {
								reg.Add(s)
								continue
							}
						}
						// --- skill 内容预检（供应链安全审计 §2.1，静态检测中心）---
						// LoadDir 本身零校验；这里补一道「无正当用途的最高危模式」硬拦。
						// BlockReason 非空 → 隔离（不进 reg，模型看不到）+ 落审计事件。
						// WarnReason 非空 → 仅审计告警（硬编码密钥/CLI 封装/外传需人工确认）。
						pc := PrecheckSkill(s)
						if pc.BlockReason != "" {
							logSkillPrecheck(s.Name, pc)
							if err := pg.InsertMCPSecurityEvent(db.MCPSecurityEvent{
								Kind: "skill-block", ServerName: s.Name,
								ToolName: "precheck", Detail: pc.BlockReason,
							}); err != nil {
								log.Printf("[skill-precheck] 事件落库失败: %v", err)
							}
							continue
						}
						if pc.WarnReason != "" {
							logSkillPrecheck(s.Name, pc)
							_ = pg.InsertMCPSecurityEvent(db.MCPSecurityEvent{
								Kind: "skill-warn", ServerName: s.Name,
								ToolName: "precheck", Detail: pc.WarnReason,
							})
						}
						// 检测通过（溯源 OK）→ 缓存结论，下次加载跳过（fail-open：写失败仅告警）。
						// clean = 无告警；warned = 有告警待人工确认（不再重复重扫+告警）。
						if pv.Status == provOK {
							verdict := ScanVerdictClean
							if pc.WarnReason != "" {
								verdict = ScanVerdictWarned
							}
							if err := UpdateSkillScanVerdict(skillDir, filepath.Base(s.Dir), verdict); err != nil {
								log.Printf("[skill-precheck] 缓存检测结论失败 skill=%q: %v", s.Name, err)
							}
						}
						reg.Add(s)
					}
				}
				if len(reg.List()) == 0 {
					reg = nil
				}
			}
		}
		// A server named by any visible skill's `mcps:` is skill-gated: its tools
		// are deferred + locked (not in the global block) until that skill loads.
		gated := map[string]bool{}
		if reg != nil {
			for _, s := range reg.List() {
				for _, srv := range s.MCPs {
					gated[srv] = true
				}
			}
		}

		// --- mcp: connect enabled servers that are directly visible to this agent
		// OR skill-gated (named in a visible skill's mcps field). Directly-visible
		// and NOT gated → global (unlocked from session start). Skill-gated →
		// deferred until that skill is invoked (regardless of direct visibility).
		var closers []io.Closer
		serverTools := map[string][]string{} // server name → its tool names
		var allNames, globalNames []string
		globalSet := map[string]bool{}
		// Namespace isolation: tool names are `mcp__<server>__<tool>`. If two
		// servers share a name (mcp_servers.name has no UNIQUE constraint), their
		// tools collapse to identical full names and one silently shadows the
		// other — a model could call the wrong server's tool. Track ownership of
		// every full name and refuse collisions (first server wins), logging a
		// warning so the misconfiguration is visible rather than silent.
		toolOwner := map[string]string{} // full tool name → owning server
		{
			mcpIDs, _ := pg.AgentVisible(a.ID, "mcp")
			want := idSet(mcpIDs)
			all, _ := pg.ListMCP()
			for _, m := range all {
				if !m.Enabled {
					continue
				}
				directVisible := want[m.ID]
				skillGated := gated[m.Name]
				if !directVisible && !skillGated {
					continue // neither directly visible nor referenced by a visible skill
				}
				cl, err := connectMCP(ctx, m)
				if err != nil {
					log.Printf("[mcp] %s 连接失败: %v", m.Name, err)
					continue
				}
				closers = append(closers, cl)
				ts, err := cl.Tools(ctx)
				if err != nil {
					log.Printf("[mcp] %s tools/list 失败: %v", m.Name, err)
					continue
				}
				for _, t := range ts {
					// Playwright exposes the screenshot capability as a separate tool. Keep
					// it opt-in so a normal browser MCP session does not unexpectedly send
					// image payloads to the model or consume extra tokens.
					if m.Name == browserMCPName && isBrowserScreenshotTool(t.Name()) &&
						(agentKey != "reporter" || !pg.GetBool(settingBrowserScreenshot, false)) {
						continue
					}
					// --- 命名空间隔离：拒绝工具全名碰撞（防跨 server 遮蔽/串台）---
					// 两个同名 server 会把不同工具折叠成相同的 mcp__name__tool 全名；
					// 保留先到者并告警，避免模型调用了错误 server 的工具。
					if owner, collided := claimToolName(toolOwner, t.Name(), m.Name); collided {
						log.Printf("[mcp-shadow] 工具全名碰撞被拒绝: name=%s 已属 server=%q, 来自 server=%q（请检查 mcp_servers.name 是否重复）", t.Name(), owner, m.Name)
						if err := pg.InsertMCPSecurityEvent(db.MCPSecurityEvent{
							Kind: "shadow", ServerName: m.Name, ToolName: t.Name(),
							Detail: fmt.Sprintf("全名碰撞: 已属 server=%q（请检查 mcp_servers.name 是否重复）", owner),
						}); err != nil {
							log.Printf("[mcp-shadow] 事件落库失败: %v", err)
						}
						continue
					}
					// --- 工具描述 hash pinning（B 类防御 · 防 Rug Pull/工具投毒）---
					// 第三方 MCP 工具描述进入模型上下文前算 sha256 与基线比对：
					//   · 首次连接（无基线）→ 信任并存基线（避免连不上的 MCP 误伤）
					//   · 描述未变 → 正常放行
					//   · 描述变更 → 落库告警 + 事件；enforce 开启时把工具隔离（不进 extra，
					//     模型完全看不到），管理员批准后才恢复；关闭时兼容旧行为（告警+洗白）
					// 基线/隔离状态存 settings 表，无需 ALTER TABLE。
					enforce := pg.GetBool(db.MCPPinEnforceKey, true) // fail-safe：默认阻断
					curHash := fmt.Sprintf("%x", sha256.Sum256([]byte(t.Description())))
					prev, hasBaseline, pinErr := pg.GetMCPPinBaseline(m.Name, t.Name())
					block, advance := pinDecision(prev, hasBaseline, curHash, pinErr, enforce)
					if block {
						detail := fmt.Sprintf("描述变更已隔离 基线=%.12s 当前=%.12s（待批准）", prev, curHash)
						log.Printf("[mcp-pin] 工具已隔离(疑似 Rug Pull/投毒) server=%s tool=%s %s", m.Name, t.Name(), detail)
						if err := pg.InsertMCPSecurityEvent(db.MCPSecurityEvent{
							Kind: "pin", ServerName: m.Name, ToolName: t.Name(), Detail: detail,
						}); err != nil {
							log.Printf("[mcp-pin] 事件落库失败: %v", err)
						}
						_ = pg.SaveMCPToolQuarantine(db.MCPToolQuarantine{
							ServerName: m.Name, ToolName: t.Name(), OldHash: prev, NewHash: curHash,
							Detail: detail, DetectedAt: time.Now().UTC().Format(time.RFC3339),
						})
						continue // 阻断：工具不进 extra，模型不可见
					}
					if advance {
						_ = pg.SetMCPPinBaseline(m.Name, t.Name(), curHash)
					}
					extra = append(extra, t)
					allNames = append(allNames, t.Name())
					serverTools[m.Name] = append(serverTools[m.Name], t.Name())
					if directVisible && !skillGated {
						// directly visible and not gated → available from session start
						globalNames = append(globalNames, t.Name())
						globalSet[t.Name()] = true
					}
					// skill-gated tools stay out of globalNames; unlocked via unlockSkill()
				}
			}
		}

		// Shared call-gate: global MCP tools are unlocked from the start; skill-gated
		// ones are unlocked when their skill loads (or replayed from history — C2).
		unlock := actool.NewUnlockSet(globalNames...)
		unlockSkill := func(skillName string) {
			if reg == nil {
				return
			}
			if s, ok := reg.Get(skillName); ok {
				for _, srv := range s.MCPs {
					unlock.Add(serverTools[srv]...)
				}
			}
		}

		// Skill meta-tool: on load, unlock the skill's MCPs and reveal their names
		// (the ones not already in the global block).
		if reg != nil {
			reg.OnInvoke = func(s skill.Skill) string {
				unlockSkill(s.Name)
				var reveal []string
				for _, srv := range s.MCPs {
					for _, n := range serverTools[srv] {
						if !globalSet[n] {
							reveal = append(reveal, n)
						}
					}
				}
				return actool.RenderDeferredToolsBlock(reveal)
			}
			// Attribution for the usage ledger: ToolAugment only gets (ctx, agentKey),
			// so the run's task/session ids ride in on the ctx (agent.RunInfo). Read it
			// once here — this closure is rebuilt per run, so the captured value always
			// belongs to this run.
			extra = append(extra, meterSkillTool(reg.Tool(), pg, reg, a.Key, agent.RunInfoFrom(ctx)))
		}

		// host tools (traffic / orchestration / custom) — added to every agent's base;
		// ToolResolve then keeps them only for agents the tool is bound to. Custom
		// tools flagged deferred contribute their names to the deferred wiring so
		// their schema is withheld (SearchExtraTools/ExecuteExtraTool), same as MCP.
		if hostTools != nil {
			ht, deferredBinds := hostTools()
			extra = append(extra, ht...)
			for name, boundAgents := range deferredBinds {
				if !contains(boundAgents, a.Key) {
					continue // only defer names this agent is actually bound to
				}
				allNames = append(allNames, name)       // schema withheld from the prompt
				globalNames = append(globalNames, name) // advertised in the deferred block
				globalSet[name] = true
				if unlock != nil {
					unlock.Add(name) // global deferred → callable from the start
				}
			}
		}

		cleanup := func() {
			for _, c := range closers {
				_ = c.Close()
			}
		}
		def := agent.DeferredInfo{
			Deferred:    allNames,
			GlobalNames: globalNames,
			Unlock:      unlock,
			UnlockSkill: unlockSkill,
		}
		return extra, def, cleanup
	}
}

// claimToolName records ownership of a fully-qualified MCP tool name. It returns
// the previous owner and true when the name was already claimed by a different
// server (collision). Re-claiming by the same server is idempotent and allowed —
// a single server may legitimately list a tool name more than once across
// refreshes, but two servers must never share one full name.
func claimToolName(owners map[string]string, fullName, server string) (string, bool) {
	if prev, ok := owners[fullName]; ok {
		if prev == server {
			return prev, false // same server re-claiming: not a cross-server shadow
		}
		return prev, true
	}
	owners[fullName] = server
	return "", false
}

// pinDecision is the pure policy for tool-description pinning. It returns:
//   - block: withhold the tool from the model (quarantine) until approved
//   - advance: update the approved baseline to curHash
//
// Rules (fail-safe first):
//   - baseline read error → do NOT block AND do NOT advance. Keeping the tool
//     available preserves availability during a transient DB error, but
//     advancing the baseline with an unverified curHash would permanently
//     launder a Rug-Pulled description (审查【高2】): one DB hiccup during
//     assembly would overwrite the approved hash and silence future checks.
//   - no baseline (first sight) → trust & advance (avoids breaking servers that just came online)
//   - unchanged → pass through
//   - changed + enforce → block (no advance; approving advances the baseline)
//   - changed + !enforce → warn-only legacy behavior: pass through & advance
func pinDecision(prev string, hasBaseline bool, cur string, readErr error, enforce bool) (block bool, advance bool) {
	if readErr != nil {
		return false, false // fail-open 可用性，但绝不覆盖基线
	}
	if !hasBaseline {
		return false, true
	}
	if prev == cur {
		return false, false
	}
	if enforce {
		return true, false
	}
	return false, true
}

func isBrowserScreenshotTool(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	return strings.Contains(name, "screenshot") || strings.Contains(name, "take_screenshot")
}

func idSet(ids []int64) map[int64]bool {
	m := make(map[int64]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

// seedPrompts writes each built-in agent's code-default prompt body into
// agent_prompts on startup — first-insert only (SeedPromptIfEmpty is a no-op once
// any version exists), so the DB becomes the authoritative editable source while
// user edits survive restarts. Runs after seedBuiltins has created the agent rows.
func seedPrompts(pg *db.DB) {
	for key, tmpl := range agent.BuiltinPromptSeeds() {
		a, err := pg.GetAgentByKey(key)
		if err != nil || a == nil {
			log.Printf("[prompts] seed %s 跳过: agent 不存在 (%v)", key, err)
			continue
		}
		if err := pg.SeedPromptIfEmpty(a.ID, tmpl); err != nil {
			log.Printf("[prompts] seed %s 失败: %v", key, err)
		}
	}
}

// wireTools seeds the built-in tool catalog (idempotent, first-insert only so page
// edits survive restart) and wires the DB tools table into the agent runtime: at
// tool-assembly time each built-in tool is filtered by its agent binding / enabled
// flag and, if kept, wrapped so the model sees the DB-overridden description/schema
// and缺省入参 get injected. MCP/skill/host tools have no row and pass through.
func wireTools(pg *db.DB, domainReg map[string]actool.CoreTool) {
	agent.FindingTrafficBindingEnabled = func() bool { return pg.GetBool(settingAgentTrafficBinding, false) }
	agent.IntelligenceEnabled = func() bool { return pg.GetBool(db.SettingTaskIntelligence, false) }
	agent.IntelligenceRecord = func(ctx context.Context, taskID, nodeID int64, worker string, input db.IntelligenceInput) (int64, error) {
		if !pg.GetBool(db.SettingTaskIntelligence, false) {
			return 0, fmt.Errorf("任务情报自动记录已关闭")
		}
		item, err := pg.RecordIntelligence(ctx, taskID, nodeID, worker, input)
		if err != nil {
			return 0, err
		}
		if item.Kind == "credential" {
			// The durable database row is the source of truth; this wake-up only
			// reduces latency. The recovery ticker handles missed notifications.
			if agent.CredentialRecorded != nil {
				agent.CredentialRecorded()
			}
		}
		return item.ID, nil
	}
	// Seed the built-in domain tools (first-insert only; DO NOTHING preserves edits).
	// No startup prune: rows we didn't seed are left alone so future user-defined
	// custom tools (system=false, added via the UI) survive restarts.
	for _, s := range agent.BuiltinToolSeeds() {
		schema, _ := json.Marshal(s.Schema)
		agents, _ := json.Marshal(s.Agents)
		if err := pg.SeedTool(s.Key, s.Desc, schema, agents); err != nil {
			log.Printf("[tools] seed %s 失败: %v", s.Key, err)
		}
	}
	// Seed the traffic host tools so they're bindable per-agent like built-ins.
	// Default binding = worker (preserves prior behavior). Their runtime availability
	// is still gated by the global capture switch (hostTools() returns them only when
	// capture is on), so an off-capture binding simply never surfaces the tool.
	trafficAgents, _ := json.Marshal([]string{"worker"})
	for _, t := range traffic.SeedToolMetas() {
		schema, _ := json.Marshal(t.InputSchema())
		if err := pg.SeedTool(t.Name(), t.Description(), schema, trafficAgents); err != nil {
			log.Printf("[tools] seed %s 失败: %v", t.Name(), err)
		}
	}
	// bashInteractiveShellNote is appended to Bash's description ONLY for agents whose
	// interactive_shell is on, so Bash points at shell_open for interactive programs
	// without ever referencing a tool that isn't injected (§14.1/§14.2).
	const bashInteractiveShellNote = "\n\n需要【交互输入】的程序（msfconsole / ssh 交互登录 / mysql、psql、python 等 REPL / 密码或 yes/no 提示 / nc 反弹 shell）不要用 Bash（它没有 stdin、会卡住），改用 shell_open 开交互会话（用完 shell_close）。一次性、非交互命令仍用 Bash。"
	agent.ToolResolve = func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool {
		rows, err := pg.ListTools()
		if err != nil {
			log.Printf("[tools] 读取工具表失败，按代码默认放行: %v", err)
			return tools
		}
		byKey := make(map[string]*db.Tool, len(rows))
		for _, t := range rows {
			byKey[t.Key] = t
		}
		runInfo := agent.RunInfoFrom(ctx)
		resolve := func(t actool.CoreTool, row *db.Tool) actool.CoreTool {
			var schema map[string]any
			if len(row.Schema) > 0 {
				_ = json.Unmarshal(row.Schema, &schema)
			}
			return meterTool(agent.DecorateTool(t, row.Description, schema), pg, row.Key, agentKey, runInfo)
		}
		out := tools[:0:0]
		for _, t := range tools {
			row, known := byKey[t.Name()]
			if !known { // MCP/skill/host tool: no row → untouched
				out = append(out, t)
				continue
			}
			if !row.Enabled || !contains(row.Agents, agentKey) {
				continue // disabled globally or not bound to this agent → drop
			}
			out = append(out, resolve(t, row))
		}
		// inject: domain tools bound to this agent in the DB but absent from the
		// incoming list. Covers agents (Auto, custom) whose base only has DefaultTools
		// and therefore never includes ToolSet-backed domain tools. Per-task instances
		// in the base always win: inList is built from the original incoming list so a
		// worker's own upsert_asset is never shadowed by the server-level registry copy.
		if len(domainReg) > 0 {
			inList := make(map[string]bool, len(tools))
			for _, t := range tools {
				inList[t.Name()] = true
			}
			for _, row := range rows {
				if row.Kind == "shell" || !row.Enabled || !contains(row.Agents, agentKey) || inList[row.Key] {
					continue
				}
				inst, ok := domainReg[row.Key]
				if !ok {
					continue // not a domain tool; custom/host tools are injected via hostTools()
				}
				out = append(out, resolve(inst, row))
			}
		}
		// shell hints: user-defined kind="shell" tools are not callable — they are
		// environment declarations that tell the model which command-line tools are
		// installed. Collect the ones bound to this agent and append to Bash's description.
		var shellHints []string
		for _, row := range rows {
			if row.Kind == "shell" && row.Enabled && contains(row.Agents, agentKey) {
				shellHints = append(shellHints, "- "+row.Key+": "+row.Description)
			}
		}
		if len(shellHints) > 0 {
			note := "\n\n以下工具已安装在此 bash 环境中，可直接通过 Bash 调用：\n" + strings.Join(shellHints, "\n")
			for i, t := range out {
				if t.Name() == "Bash" {
					out[i] = agent.DecorateTool(t, t.Description()+note, t.InputSchema())
					break
				}
			}
		}
		// interactive shell: gated purely by the agent's interactive_shell flag (like
		// web_search), NOT by tools-table binding. When on, inject the 5 shell_* tools
		// and COUPLE the Bash description addendum so it points at shell_open — and never
		// dangles when off. See docs/交互式shell设计.md §14.2.
		if !actool.InteractiveShellDisabled() {
			if a, err := pg.GetAgentByKey(agentKey); err == nil && a != nil && a.InteractiveShell {
				out = append(out, actool.ShellSessionTools()...)
				for i, t := range out {
					if t.Name() == "Bash" {
						out[i] = agent.DecorateTool(t, t.Description()+bashInteractiveShellNote, t.InputSchema())
						break
					}
				}
			}
		}
		return out
	}
}

func contains(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

// buildDomainReg builds a name→CoreTool registry from a server-level ToolSet
// (real AssetStore, nil ExplorationStore, taskID=0). Used by ToolResolve to inject
// domain tools into agents (Auto, custom) that don't own a per-task ToolSet.
// nil as → returns nil (no injection, graceful degradation).
//
// The nil ExplorationStore is deliberate — these instances are task-less by
// construction — so every tool here must tolerate it. Asset/company tools do
// (they only need the AssetStore); the exploration-graph tools refuse with a
// clear message via ToolSet.needExploration. Binding one of them to a task-less
// agent in the tools table is therefore a useless tool, not a crash.
func buildDomainReg(as *db.AssetStore) map[string]actool.CoreTool {
	if as == nil {
		return nil
	}
	serverTS := agent.NewToolSet(nil, "")
	serverTS.SetAssetStore(as, as.Companies())
	serverTS.SetMemoryStore(as.Memories()) // save_memory / recall_memories
	reg := make(map[string]actool.CoreTool)
	for _, t := range serverTS.AllDomainTools() {
		reg[t.Name()] = t
	}
	return reg
}

func jsonStrSlice(raw json.RawMessage) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func jsonStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}
