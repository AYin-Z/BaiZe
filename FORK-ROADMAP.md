# BaiZe 二开路线图（Fork Roadmap）

> 本文件记录本地 fork 的改进方向与优先级。每条包含：现状 / 证据 / 方案 / 验收标准。
> 生成时间：2026-12-04。对应本地沙箱部署见 `C:\Users\liwei\BaiZe\部署说明.md`。

---

## 0. 背景

- 代码来源：`github.com/Aqr325/BaiZe`（AGPL-3.0），上游母本 `RuoJi6/ARTEX`。
- 本地形态：WSL2 沙箱内源码构建（`cmd/baize` + `-tags embedui`），systemd 托管，PostgreSQL 跑在容器里。
- 已实测发现的问题（按影响排序）：

| # | 问题 | 位置 | 影响 |
|---|---|---|---|
| 1 | 有 `deny` 约束时**每次**工具调用都转人工审批 | `guard/guard.go` 分支 2 | 任务不可用；设置页无效 |
| 2 | Fence 在自然语言约束下不激活 | `guard/fence.go` + `task_constraints.match/pattern` | 退化到问题 1 |
| 3 | `build.sh` 等 9 处指向不存在的 `./cmd/artex` | `build.sh` / `install.sh` / `update.sh` / `dev.sh` / README | ✅ 已修：统一改为 `./cmd/baize` |
| 4 | `guard` 两个测试 fixture 的 `mode` 违反 DB check | `guard/*_test.go` | ✅ 已修：fixture 传 `enforce` |
| 5 | 命名不一致：module/二进制/环境变量仍是 ARTEX | 全仓 | 二开认知成本、发布物混淆 |

---

## 1. P0 · 审批噪音（已完成）

**现象**：worker 每次工具调用（含 `WebFetch`、`ls`、`curl`）都弹人工审批。实测一次任务产生 196 条 allowed、其中 120 条是 WebFetch。

**根因**：`guard.applyIntercept` 的兼容分支——任务只要有任意 `kind=deny` 约束且 Fence 未激活，就无条件 `askWithDecision`。该分支只预判 deny 规则，**不读** ask/allow 拦截规则，所以设置页调整不生效。

**改动**（已在 `baize-dev` 落地）：
- 按平台自身的动作分级收敛：A0/A1（只读观测、单次探测）→ 放行 + 审计留痕；A2+（写/删/提权/外传）→ 仍逐条审批。
- 显式 deny 规则照旧硬拦；显式 ask 规则对只读调用仍生效。
- 新增 `Guard.SetStrictDenyEscalation(true)`：高敏任务可恢复“全量审批”。
- 回归测试：`deny_constraint_readonly_test.go`（新增 2 例）+ `deny_constraint_test.go`（2 例改为 A2 fixture）。

**验收**：`go test ./guard/ -run DenyConstraint` 全绿；跑一个含 deny 约束的任务，只读工具调用不再产生 `intercept_pending` 行。

**待办**：
- [ ] 提交为独立 commit（`fix(guard): 按动作分级收敛 deny 约束下的审批`）
- [ ] CHANGELOG 增加条目
- [ ] UI 文案：设置页加一句“deny 约束只对 A2+ 动作强制审批”

---

## 2. P1 · Fence 从自然语言约束自动提取 scope

**现状**：planner 通过 `set_constraints` 写入的是自然语言（如“测试范围仅限 cyberswat.cn 及其归属资产”），`match/pattern` 为空 → `Fence.Active()` false → 永远走旧分支。

**方案**：
1. 新增 `guard.ExtractScope(text)`：从文本中确定性抽取域名、URL、CIDR、IP（正则 + 白名单 TLD 校验），**只抽明确写出的**，抽不到就返回空。
2. `buildTaskFence`：`allow` 约束若抽到 scope，生成 `FenceRule{Kind:"allow", Match:"host", Pattern:...}`；`deny` 约束保留文本匹配。
3. 越界调用走 `fenceAsk`（授权后同 surface 记忆，不再重复问）。
4. 保守策略：抽不出 scope 时**不**自动升级为“全量审批”，退回动作分级路径。

**风险**：正则误抽导致越界误放行 → 用“只抽明确域名/IP/URL + 抽不到就保守”的双重兜底；提供 `guard_fence_auto_scope` 开关（默认开）。

**验收**：单测覆盖 域名/URL/CIDR/IPv6/无 scope 五类；任务详情页能看到“自动识别的允许范围”。

---

## 3. P1 · 命名与构建收口

**现状**：
- `go.mod` module = `github.com/Autumn-27/baize`；
- 入口在 `cmd/baize`，但 `build.sh` 编译 `./cmd/artex`；
- 二进制名 `artex`，环境变量 `ARTEX_*`。

**方案（分两步，避免一次性大爆炸）**：
1. **兼容层**：`build.sh` 改为 `./cmd/baize`；二进制仍输出 `artex`（systemd/docker 兼容）；所有 `ARTEX_*` 环境变量加 `BAIZE_*` 双读别名。
2. **重命名**：module path → `github.com/<your-fork>/baize`（全局替换 import）；`cmd/baize` 保留同时新增 `cmd/artex` 兼容 shim；发布物改名 `baize`。

**验收**：`./build.sh` 一条命令产出可运行二进制；`go build ./...` 无残留旧 import。

---

## 4. P2 · 测试基线

- [ ] 修 `guard_stopworker_test.go` / `guard_skillcontent_test.go` 的 `mode` 参数（应为 `enforce`）。
- [ ] `go test ./...` 在**干净库**上全绿（当前依赖 `ARTEX_PG_DSN`，缺库时 skip 会掩盖问题）。
- [ ] 引入临时 schema 或 testcontainers，避免测试污染开发库。
- [ ] CI 加 `gofmt -l` + `go vet` + `go test ./...` 门禁。

---

## 5. P2 · 沙箱网络自检

**背景**：WSL2 NAT 在切网络/VPN/睡眠后会整段失效，表现为“模型全部超时”，但 UI 与后端都正常，极易误判为 API/密钥问题。

**方案**：
- 后端启动时 + 每 5 分钟探测 `api.deepseek.com`（或当前 profile 的 base_url）TCP 可达性；
- 不可达时在 `/api/health` 返回 `network: degraded`，UI 顶部常驻横幅“沙箱网络异常：模型调用会失败”；
- 引擎在 `network degraded` 期间**不做模型重试**（直接挂起意图），避免把 500 超时当模型错误烧 token。

**验收**：断网测试 → 横幅出现、token 不增长；恢复后自动继续。

---

## 6. P3 · 审批体验与可观测

- 同一任务内“同工具 + 同动作类型”批准一次即可复用（参考 Fence 的 `IsAuthorized` 记忆）。
- 批量批准 / 一键“本任务全部允许 A1”。
- 指标：每任务审批次数、按工具分布、平均等待时长；写入 insights 页。
- 审批卡片展示“为什么被问”（命中哪条约束/规则）。

---

## 7. 工程约定

- 分支：`main` 跟随上游，功能分支 `feat/xxx`，修复 `fix/xxx`。
- 每个改动必须有单测或可复现步骤；涉及 DB 的改动附迁移。
- 提交信息用 Conventional Commits；CHANGELOG 按版本归档。
- 先跑通 `gofmt + vet + test` 再提交，避免把我们发现的上游问题带进新代码。
