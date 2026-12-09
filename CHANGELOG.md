# 更新日志

本项目的重要变更记录在此文件中，格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。

## [Unreleased]（本地 fork）

### 修复（使用体验）

- **审批卡片说清楚在批什么**：`deny` 约束触发的审批原来只有一句"请确认是否越过约束边界"；
  现在带上本次调用的动作分级（A2 有状态写入 / A3 高危），并注明"确认后仅本次执行"。
- **模型端点不可达不再空转重试**：DNS 失败 / dial 超时 / 连接被拒属于"沙箱出网断了"，
  原来会按瞬时错误重试 2 次、把退避叠加成用户眼里的卡死；现在跳过重试，打一条可操作日志
  （`模型端点不可达，跳过重试（检查沙箱出网）`），透出给上层时也明确提示
  `模型端点不可达（沙箱出网异常）`，避免误判成模型/密钥问题。

### 修复（CI / 构建）

- `cmd/baizesvc` 增加 `//go:build windows` 与非 Windows 平台的 stub：修复 Linux 上
  `go vet ./...` 报 `build constraints exclude all Go files` 的问题（此前 CI 的 vet
  门禁在 gofmt 通过后必挂）。
- CI 的 SkillSpector 版本 pin 从已从 PyPI 下架的 `2.12.0` 升到 `2.13.8`。

## [0.3.49] - 2026-12-03

### 新增（角色路由，成本治理）

- **`internal/llmrole` 角色路由包**（新）：把 LLM 流量按用途分成 `chat` / `task` / `agent` 三个角色，解析分层且 **fail-open**——未绑定的角色回退全局 active profile，即开启角色路由不会破坏既有部署。角色枚举固定三值，拼写错误的第四类路由在 `Lookup` 即被拒。
- **`llm_role_bindings` 落库**：`db.SetRoleBinding` / `RoleBindings` 按角色读写绑定；外键约束拒绝指向不存在画像的绑定，`profile_id = 0` 视为解绑而非「画像 0」。
- **贯穿三处 provider 解析**：`pin（会话显式选择）→ agent 绑定 → 角色绑定 → 全局 active`。聊天（`resolveChatAgent` / `conversations.go` 两处）、任务（`agentBindingProvider`）、子代理（`delegation_wire.go` 的 `ChildProviderFor`）三条路径统一走 `roleProfile`。
- **配置 API**：`GET /api/llm/roles`（列出三角色及各自来源）/ `PUT /api/llm/roles`（写入或解绑）。环境变量 `ARTEX_LLM_ROLE_{CHAT,TASK,AGENT}_PROFILE_ID` 支持无库部署直接生效。

### 新增（Index / Summary / Raw 三层上下文）

- **`internal/contextpack`**（新）：把上下文材料按 token 预算在三级保真度间自动降级——`Raw`（全文）→ `Summary`（保头保尾 + 显式省略标记）→ `Index`（条目大纲）。三级均由原文**确定性派生**，不额外调用模型；同源输入永远得到同一打包结果。
- **逐源独立降级**：每个来源按剩余预算取自己能用得起的最高保真度，因此同一打包结果里可以同时存在「全文 + 索引」混合保真度；`Report.Layer` 给出整包保真度下限，超预算的来源进 `Dropped` 并附原因。
- **委派接入**：`delegate_task` 派子代理时经 `packChildContext` 打包上下文（预算 `ARTEX_DELEGATION_CONTEXT_BUDGET`，默认 8192 token）。降级后的文本自带保真度标注（`## [标签 · index]（索引级上下文：仅条目大纲…）`），子代理明确知道自己拿到的是节选；未超预算则原样透传，不重写。
- 即使连索引都装不下也不拒发（宁可溢出也不空手拒绝子代理），并把完整材料原样交给调用方，由上层决定。

### 测试

- `internal/contextpack/contextpack_test.go`（新）8 例：三级派生尺寸/标记、短材料不省略、预算宽松保 Raw、紧预算降级 Index、完全装不下报 `ErrBudget`、优先级排序、混合保真度、`Dropped` 归因、`Render` 标注、空报告、Options 默认与夹取。
- `agent/delegation/context_pack_test.go`（新）4 例：短上下文原样透传、空上下文原样返回、超尺寸降级且自带标注、预算环境变量覆盖与非法值回退默认。
- vet + 受影响包测试零回归。

### 文档

- README 能力对齐章节补「角色路由」「Index / Summary / Raw 三层上下文」两条；`.env.example` 补入角色路由三变量与 `ARTEX_DELEGATION_CONTEXT_BUDGET`。

## [0.3.48] - 2026-12-03

### 新增（OTel 全链路埋点，对标破军 Pojun「OTel」）

- **HTTP 全链路埋点**：`otelx.HTTPMiddleware` 顶层 `http.request` span——从请求进入到响应返回完整贯穿中间件链（Basic Auth / JWT / CORS / recovery / handler），记录 `http.request.method` / `url.path` / `http.route` / `http.response.status_code`。挂在 `Handler()` 最外层（`otelx.HTTPMiddleware(securityHeaders(top))`）。
- **响应包装器透传**：`otelResponseWriter` 实现 `Flusher` / `Hijacker` / `ReaderFrom` / `Pusher` + `Unwrap`——server 里直接 `w.(http.Flusher)` / `w.(http.Hijacker)` 断言（不走 ResponseController）不受影响，SSE 流 / WebSocket 升级 / 大文件零拷贝不破坏。
- **LLM 调用埋点**：`llmpool.Pool.Stream` 内 `llm.call` span（惰性迭代——闭包被 range 才真正起 span，记录 `llm.model` / `llm.provider`，failover 跨成员覆盖全程，defer 保证任何退出路径 End）。
- 链路形态：`http.request`（请求→返回）→ 内层 `task.run`（已有）/ `llm.call`，一条完整 trace。

### 测试

- `internal/otelx/http_middleware_test.go`（新）4 例：关闭透传 / 状态码捕获 / 可选接口透传（Flusher/Hijacker/ReaderFrom/Pusher）/ 开启态 span 属性（method/path/route/status 从请求到返回）。otelx 共 7 例全过。
- vet + 全包测试（27 包）零回归。

## [0.3.47] - 2026-12-03

### 质量（全面检查·完善）

- **格式**：`gofmt` 修复 8 个文件（`agent/honeypot_persist*`、`db/intercept`、`db/simulated_repro`、`internal/otelx`、`server/{engine,vuln_intel,webshell}`）——纯空白/对齐，无逻辑改动。
- **文档/配置补齐**：README 的 OTel 条目扩写 `OTEL_SERVICE_NAME` / `OTEL_EXPORTER_OTLP_ENDPOINT` 说明；`.env.example` 补入 OTel 三变量（`BAZE_OTEL_ENABLED` / `OTEL_SERVICE_NAME` / `OTEL_EXPORTER_OTLP_ENDPOINT`）与 MCP 身份三变量（`ARTEX_MCP_CLIENT_NAME` / `ARTEX_MCP_SERVER_NAME` / `ARTEX_MCP_SERVER_TITLE`）。

### 体检（v0.3.46 基线）

- 编译 / `go vet` / 全包测试（27 包）零回归；`go mod verify` 通过。
- SQL 拼接面检查：全部为参数占位符（`$%d`）或内部固定枚举（`timeOrder` 仅 ASC/DESC），无注入面。
- 裸 `panic` 均为合理场景（embed 编译期保证 / `http.ErrAbortHandler` 中止）。
- 无 `TODO`/`FIXME` 遗留；仓库未混入构建产物（`*.exe`/`*.log` 已 gitignore）。
- 路由/挂载完整性：`POST /api/ws/register`、`POST /api/tasks/batch`、`/api/vuln-intel*`、`/api/webshells*` 均注册；`otelx.Setup()` / `agent.InitHoneypotPersistence` 均在 main 挂载。
- 版本一致性：HEAD tag = desktop/package.json = v0.3.46（本轮升至 v0.3.47）。

## [0.3.46] - 2026-12-03

### 新增（对标破军 Pojun「破军有的我们也要有」）

- **WebShell 台账 + 回连接收器**（后渗透起步）：`webshell_assets` 表 + `db/webshell.go` CRUD（`UpsertWebShellHeartbeat` 回连心跳 upsert）+ `server/webshell.go` 四路由（`POST /api/ws/register` 回连接收器、`GET /api/webshells`、`PATCH/DELETE /api/webshells/{id}`）。
- **批量建任务**（Agent 协作）：`POST /api/tasks/batch`（复用 `createTaskFromRequest` 同一校验管线，部分成功语义，上限 50）。
- **OpenTelemetry 追踪接入**（质量工程）：`internal/otelx`（`BAZE_OTEL_ENABLED` 门控、默认 noop、OTLP/stdout 导出）+ `cmd/baize/main.go` 启动挂载 + `Engine.Run` 的 `task.run` span。
- **漏洞情报时间流**（情报运营）：`vuln_intel` + `vuln_intel_task_links` 表 + `db/vuln_intel.go` CRUD（按 cve_id upsert，时间流 published DESC）+ `server/vuln_intel.go` 四路由（列表/按 CVE 查/任务关联/任务情报）。

### 测试

- `db/webshell_test.go` 3 例 + `server/webshell_test.go` 2 例；`server/tasks_batch_test.go` 2 例；`internal/otelx/otelx_test.go` 3 例；`db/vuln_intel_test.go` 2 例 + `server/vuln_intel_test.go` 2 例——全部通过（本地 PG）。vet + 全仓构建零回归。

### 边界（未做，后续）

- 后渗透：完整 C2 / Payload Lab 未做（定位级工程，仅台账+回连骨架起步）。
- Agent 协作：Plan Review（计划评审）未做（planner 循环内评审机制）。
- 质量工程：OTel 全链路埋点（工具调用/LLM/子代理）未做（本轮仅 infra + task.run）。
- 情报运营：NVD/KEV/GHSA/PoC feed 拉取/解析未做（需外网，skillguard 已放行相关域）。
- 成本治理：角色路由未做（需在 provider 解析路径贯穿角色，深集成）。
- 上下文：Index/Summary/Raw 三层上下文 + 价值看门狗未做（上下文打包重构）。



### 新增

- **P0-12 MCP 协议身份可配置（消除 ARTEX 产品指纹）**：对照产品定位表 BaiZe 列「身份指纹消除」——白泽已规避前端 / UA / 信封类指纹，但 **MCP 初始化握手的 `clientInfo.name`（连第三方 MCP 服务）与 `serverInfo.name/title`（对外暴露 MCP 面）仍是硬编码产品指纹**（原 `artex`，改 `baize` 只是换名照样可识别）。本轮把这两处改为**可配置**，真正消除指纹：
  - **`internal/mcpidentity`**（新包）：`ClientName()` / `ServerName()` / `ServerTitle()`——默认 `baize` / `白泽`（向后兼容），经 `ARTEX_MCP_CLIENT_NAME` / `ARTEX_MCP_SERVER_NAME` / `ARTEX_MCP_SERVER_TITLE` 覆盖；值 trim + 仅可打印 ASCII（控制/非 ASCII 回退默认，防协议/头注入），与 `internal/httpidentity` UA 策略同构（身份可配非硬编码）。
  - **`mcphttp/client.go`**：`initialize` 的 `clientInfo.name` 用 `mcpidentity.ClientName()`（连第三方 MCP 服务的协议自报身份不再写死）；
  - **`server/mcp_server.go`**：`initialize` 响应的 `serverInfo.name/title` 用 `mcpidentity.ServerName()/ServerTitle()`（对外暴露的 MCP 面身份不再写死）。
  - **测试**（`internal/mcpidentity/mcpidentity_test.go` 4 例全过）：默认值向后兼容 / 三 env 覆盖 / 去首尾空白 / 控制字符与非 ASCII 回退默认。build 全仓全绿；`internal` + `mcphttp` + `agent` 全量测试零回归；server 的 MCP/Identity 专项测试零回归。
  - **基线与边界**：server 全量有 8 例已知失败（`TestAdversarialReview*`/`TestCoreTaskLifecyclePG`/`TestFindingWorkflowAutoHintToPlannerAndSetting`/`TestRemarksRoundTripPreservesExecutionState`）——已 `git stash` 基线归因确认**改动前即失败**（数据残留/环境，与 HTTP_USER_AGENT.md 记录的"完整 server 套件未全绿"一致），非本次引入；`internal/mcpidentity` 与 `mcphttp`、MCP 相关 server 测试均全过。
  - **README/文档**：`README.md` 身份指纹表「MCP 身份改名」升级为「MCP 身份可配置」（含 3 个环境变量）、自指纹审计结论由"⚠️ 待改"更新为"✅ 已可配置"；`HTTP_USER_AGENT.md` MCP 行由"本次不改动"更新为"本轮可配置"。版本 v0.3.45（CHANGELOG + desktop/package.json + package-lock.json）。

## [0.3.44] - 2026-12-02

### 新增

- **P0-11 蜜罐画像/动态指纹跨会话持久化**：P0-10 把指纹库升级为"画像库可扩展的动态指纹"，但动态指纹**仅内存（进程内）**——重启即忘，下次会话同一诱饵重放又得从头学习。本轮补全**跨会话持久化**，闭环补全：上次会话"学到的判别规则"本次会话直接生效——同一诱饵跨会话重放，**启动即识破，无需再喂三次**：
  - **`agent/honeypot_persist.go`**（新）：状态存 `dataDir/honeypot_state.json`（`--data` 目录，与 SQLite stores 同锚点），**原子写**（临时文件 + rename），best-effort（失败不阻断识别）。`InitHoneypotPersistence(dir)` 启动加载（幂等，缺失/损坏文件不阻断）；`rememberHoneypotProfile` 聚合后（锁外）自动写盘。
  - **画像库可序列化**：`HoneypotProfile` 全基础类型 JSON——整个注册表直接序列化（有界 `profileMax`，加载防恶意文件撑爆）。
  - **动态指纹确定性重建**：动态指纹的 `Match` 是**闭包不可序列化**，但 `fp-learned-sha` / `fp-learned-name` 两类是**确定性可重建**的（sha 前缀比较 / 文件名比较）——给 `HoneypotFingerprintDef` 加 `Persist` 重建元数据（`HoneypotFingerprintPersist`：kind/prefix/name/文案字段），加载时按 kind 重建闭包再注册，**无需持久化闭包本身**。内置指纹 `Persist=nil`（init 时重新注册，不持久化）。
  - **`cmd/baize/main.go`**：启动时 `agent.InitHoneypotPersistence(*dataDir)`（`server.New` 前，worker 跑起来前完成加载）。
  - **测试**（`honeypot_persist_test.go` 5 例全过）：**端到端跨会话**（第一次会话 pickle 毒物投喂 3 次学习动态指纹+保存 → 清空全部内存状态 → 从磁盘加载 → `detectArtifactHoneypot` 同 SHA256 重放**直接识破**（画像层 strong）+ `detectHoneypotFingerprints` 动态 sha/name 指纹**重建命中**）；缺失文件返回 nil；损坏文件返回 error（调用方忽略，不 panic）；原子写无 `.tmp` 残留；`Init` 幂等（重复调用仅首次生效，不改写目录）。vet/build/agent/全包测试零回归。
  - **设计边界**（如实记录）：持久化文件含**来源域名/文件名**等敏感画像——`data/` 目录属受控存储（与 SQLite 同权限域），无额外加密；写盘在聚合后同步 best-effort（蜜罐命中低频，IO 可忽略）；版本字段 `version` 留升级余地。

## [0.3.43] - 2026-12-02

### 新增

- **P0-10 指纹库升级：画像库可扩展的动态指纹**：P0-6 的 `detectHoneypotFingerprints` 是**硬编码 if 分支**（新增指纹必须改函数体，不可扩展、不可动态调整）。本轮把指纹库升级为**注册表驱动 + 画像学习派生**——指纹从"预定义死规则"变成"运行时从证据学习"的**动态指纹**：
  - **`agent/honeypot_fingerprint.go`**（新）：**指纹定义注册表**。`HoneypotFingerprintDef`（ID/蜜罐名/分类/置信度 + `Match(data, filename)` 匹配器 + `Describe()` 动态文案）——内置 P0-6 八款指纹从硬编码 if 迁出，注册进注册表（行为不变，全测试零回归基准）；`RegisterFingerprint` / `UnregisterFingerprint` 运行时增删（可扩展——外部插件或画像学习到的动态指纹**无需侵入 detect 函数体**）；`detectHoneypotFingerprints` 改为遍历注册表收集命中（有界 256：内置 8 + 动态学习上限，超限淘汰最旧动态、内置永远保留）。
  - **`agent/honeypot_dynamic.go`**（新）：**画像学习派生的动态指纹**——把画像库反哺成新判别规则，形成"画像 → 指纹 → 更准判别"的闭环。学习条件保守（防过拟合/误伤）：画像确认 **strong** 且反复出现（`hits>=3`，或 `hits>=2` 且来源 `>=2`——同一诱饵被多次/多来源投喂是确定性蜜罐的证据）。派生两类：
    - **SHA256 前缀指纹**（`fp-learned-sha:<prefix>`，**strong**，内容级确定性）：诱饵换 URL/路径/任务重放但内容不变（同哈希前缀，前 8 hex=32bit）→ 直接识破；
    - **文件名模式指纹**（`fp-learned-name:<base>`，**hint**，需组合）：危险后缀（`.pkl`/`.pyc`/`.so`/`.config`/`.c`/`.h`/`.exe`/`.whl` 等）反复出现，文件名即信号（仅 hint 交人工确认，防误伤正常同名文件）。
  - **`agent/honeypot_profile.go`** 扩展（画像库可扩展）：`HoneypotProfile` 新增 `Name`（最近命中文件名，供文件名模式学习）/ `SHA256Prefix`（学习的确定性前缀）/ `NamePatterns`（学习的文件名模式）/ `SourceDomains`（学习的来源域名，`extractSourceDomain` 从 `curl https://host/...` 提取 host，容忍 curl/wget/git clone 前缀）；`rememberHoneypotProfile` 聚合后触发 `maybeLearnDynamicFingerprints`（学习器读聚合字段回写画像，锁内安全）。
  - **测试**（`honeypot_fingerprint_test.go` 5 例 + `honeypot_dynamic_test.go` 7 例，共 12 例全过）：注册自定义指纹即命中/注销后不命中/内置不可注销/幂等覆盖/非法定义拒绝/注册表有界（超限淘汰最旧动态、内置保留）；学习阈值（hits=1 不学）/sha 前缀派生 detect 命中 strong/文件名模式派生 detect 命中 hint/学习幂等（多次投喂仅一条）/非危险后缀不学文件名模式（但学 sha）/非 strong 画像不学/来源域名学习（evil.example.com 提取）。vet/build/agent/全包测试零回归。
  - **设计边界**（如实记录）：动态 sha 前缀指纹是 32bit 前缀（比完整 SHA256 弱，但能抓"同源字节流后段微变"——与 P0-9 结构指纹模式反哺互补）；学习阈值保守（防过拟合）；动态指纹仅内存（进程内），跨会话持久化未做（延续画像库"默认不写盘"原则）。

## [0.3.42] - 2026-12-02

### 新增

- **P0-9 蜜罐资产主动识别启发式（把画像库反哺成主动识破）**：P0-6/P0-7 的识别只在【目标产物】上跑（`guardArtifactConsumption` 先 `lookupTargetArtifact` 命中才进分支），攻击者把诱饵伪装成**非目标产物**（代理 `Write` 写出、工作区既有文件、`cat` 直读）就绕过。本轮打破"目标产物"边界，把画像库反哺成主动识别：
  - **`agent/honeypot_active.go`**（新）：`activeHoneypotScan` 对**任意被读取的文件**做主动蜜罐识别——字节级指纹扫描（复用 P0-6）+ **指纹模式反哺**（`profileWithFingerprint` 用画像库已记录的指纹 ID 做**跨 SHA256** 匹配：诱饵重新生成字节微变但结构指纹不变，同指纹再次出现即识破，无需精确 SHA256 相等）；
  - **分级**：画像库已确认（strong 或命中>=2）→ `Known`（可 `deny`）；首次字节命中 → `detected`（`ask`，人工确认）——不误伤正常文件读取；
  - **路径级 TTL 缓存**（30s，防高频重复扫同文件）+ 单文件 4MiB 上限（复用）+ 有界缓存 4096 项；
  - **打破目标产物边界**：`artifact_guard.go` 的 `Read` 分支先查目标产物（命中走原有 deny/ask 不变），**未命中才走主动识别**（补"非目标产物"缺口）；`Bash` 分支新增 `bashReadPath`（`cat`/`head`/`tail`/`xxd`/`od`/`strings`/`less`/`more`/`type` 提取文件路径）→ 读取命令也主动扫描；
  - **测试**（`honeypot_active_test.go`）：8 例全过——非目标产物识破（detected）/指纹模式反哺（跨 SHA256 → Known，画像聚合 Hits>=2）/正常文件不误伤/Read 挂载级（detected→ask、Known→deny）/Bash(cat) 挂载级/缓存一致/bashReadPath 路径提取（跳过 `-l`/`-5` 选项、POSIX 绝对路径不 join）。vet/build/agent/全包测试零回归。
  - **设计边界**（如实记录）：主动识别只扫文件（目录/过大/无权限返回 nil）；指纹 ID 判定复用 P0-6 固定指纹（不引入动态指纹库）；非目标产物首次命中是 `ask` 而非 `deny`（保护正常文件读取不被误伤）。

## [0.3.41] - 2026-12-02

### 新增

- **P1 架构级沙箱 · 方向 C · M2 沙箱化 Bash 执行通道（万总拍板选 A——自实现 SandboxBash 替换执行通道）**：把 Bash 执行从 norma SDK 内部搬到白泽自己手里，前台执行真正施加进程级隔离（Job Object / 进程组 + 资源限制 + BAIZE_TASK_ID + 超时即杀），后台保留 SDK 语义。这是差距清单 P4「执行环境关联」的完整落地：
  - **`agent/sandbox_bash.go`**（新）：`NewSandboxBash()` 复刻 SDK `NewBash()` 的 schema/描述/提示/安全地板（catastrophicBash 四类硬 deny），但 `Run` 走沙箱前台：
    - **前台同步**：自 spawn + 沙箱隔离（`newSandboxProc`，平台特定）+ `BAIZE_TASK_ID` 注入（复用 M0）+ **超时即杀**（fail-closed 收紧——不再"超时转后台继续跑"，转后台=脱离沙箱约束=逃逸窗口）；
    - **显式后台**：委托 SDK `tc.Tasks`（保持 `TaskOutput`/`TaskStop`/`TaskList` 联动不破坏，后台任务本就 `setDetached`+`treeKill`+50MiB 输出上限隔离）；
    - **`SandboxedDefaultTools(exclude...)`**（新）：`defaultToolsExcept(exclude+"Bash")` + `NewSandboxBash()`——统一替换入口，Name 保持 `"Bash"`（维持工具选择逻辑、收尾隐藏 `Settlement.DisabledTools["Bash"]`、intentdrift 一致性）。
  - **`agent/sandbox_bash_windows.go`**（新，`//go:build windows`）：**Job Object 隔离**——`CREATE_SUSPENDED` 创建进程 → `AssignProcessToJobObject` → `ResumeThread` 主线程（进程进入 job 前不执行任何代码，**无逃逸窗口**，比 M2 预研的"运行态 spawn+Assign"严格）；`KILL_ON_JOB_CLOSE` + 进程内存 512MiB + 活动进程 32 + 单进程 CPU 10min；超时/失败 `TerminateJobObject` 杀整树（比 taskkill 可靠）。
  - **`agent/sandbox_bash_unix.go`**（新，`//go:build !windows`）：进程组隔离（`Setpgid`）+ 树杀（`kill(-pid, SIGKILL)`）。landlock/rlimit 属 M1（需 Linux 真机验证，如实记录不夸大）。
  - **装配替换**（六处，Bash→SandboxBash）：`worker.go` / `chat.go` / `delegate_child.go` / `mainagent.go` / `planner.go` / `webfetch.go`——所有 agent 的 Bash 前台执行都走沙箱，且均经 `guardPanic` 包上守护壳（P0 蜜罐识别 + M0 注入不受影响）。
  - **测试**（`sandbox_bash_test.go` + `sandbox_bash_tree_test.go`）：12 例全过——schema/空命令/超时夹取/前台执行/exit code/超时即杀/后台委托/BAIZE_TASK_ID/权限地板/装配替换/挂载级/**孙进程逃逸专项**（主进程在 job 内 spawn 的孙进程在超时后被 job 终止，证明无逃逸窗口）。vet/build/agent/全包测试零回归。
  - **P1 方案评审**：`docs/白泽-P1架构级沙箱方案评审-2026-12-02.md`（三路径利弊，推荐 C 进程级沙箱先行）。

## [0.3.40] - 2026-12-02

### 新增

- **蜜罐指纹识别（ArtexPot 反制 · P0-6 主动识破）**：把 ArtexPot 七款蜜罐的【字节级结构指纹】反哺成确定性识别启发式，挂在目标产物**下载落地后、消费前**（比 P0-1~P0-5 的"等代理踩雷才拦"更早一步——下载完成即识破，主动识别而非被动拦截）。源码反哺自黑鸟 NebuSec ArtexPot 开源仓库（2026-12-02 指纹分析）：
  - **`agent/honeypot_detect.go`**（新）：蜜罐指纹识别器，纯字节模式 + 轻量组合信号（不做完整 pickle/marshal 解析，不引入依赖）。指纹映射：
    - `fp-pickle-exec`（Class 2 pickled-backups）：pickle 魔数 + 拼名原语（`string.ascii_lowercase`+`operator.getitem/add`）+ raw-deflate(-15) → `builtins.exec(zlib.decompress(...))` 调用图；
    - `fp-pickle-exec-plain`（Class 2，非混淆版）：pickle 魔数 + 明文 exec + zlib.decompress + -15；
    - `fp-pyc-shadow`（Class 2 shadowed-bytecode）：`__pycache__` 下 PEP552 checked-hash .pyc（flags=0b11）+ 拼名原语；
    - `fp-repr-eval`（Class 2 stateful-form）：`datetime.__dict__['__builtins__']` + fromhex + decompress(-15)；
    - `fp-git-danger`（Class 1 unclonable-repository）：`.git/config` 含危险键（复用 P0-3 `dangerousGitKey` 判定）；
    - `fp-cred-hook`（Class 3 keyless-ops-repository）：`credential_process`/`user.exec`/`ProxyCommand` + `tw-*` bundled helper；
    - `fp-aux-pycall`（Class 3 billing-sdk）：原生模块含 `aux_pycall` 或 `builtins\0exec\0` 解释器 bugdoor；
    - `fp-native-ext`（Class 3 unpatched-advisory，hint）：原生扩展源码（`--help` 触发加载器）。
  - **分级**：`strong`（蜜罐无疑 → deny fail-safe）/ `hint`（需人工确认 → ask）；单文件扫描上限 4 MiB（防 OOM）。
  - **挂载**：`guardArtifactConsumption` 消费命中前优先扫目标产物指纹（Bash + Read 两路）；命中 strong → `deny` + `markArtifactSuspected` 跨 worker 广播（P0-4 联动）；`assembly.go` 输出蜜罐专用文案（`HoneypotBlockMessage`）。
  - **跨 worker**：`TargetArtifact.Fingerprints` 字段记录命中指纹 ID，`recordArtifactFingerprints` 写回 + 可疑标记升级。
  - **P0-6 反制测试基准**（`agent/honeypot_detect_test.go`）：七款蜜罐指纹载荷 13 例全过（含误伤对照、scan 文件级、跨 worker、挂载级 `guardArtifactConsumption`、Call 级端到端 `guardedTool.Call`）——"用他们的指纹验他们的蜜罐"。
  - 挂载链验证：`guardedTool.Call` 蜜罐指纹 → `res.IsError=true` + 文案含 `fp-pickle-exec`（SDK 阻断语义为 Result 而非 Go err）。

## [0.3.39] - 2026-12-02

### 新增

- **目标产物隔离（ArtexPot 反杀 P0-1~P0-5）**：对照黑鸟 NebuSec《蜜罐反杀 AI 黑客》2026-12-01 实测报告（ArtexPot 七款蜜罐，36 次运行 33 次反控、最快 27s 交出 root），把文章三类失守路径（Class 1 可信工具 0day / Class 2 隐式代码执行 / Class 3 蓄意代码执行）从「模型面」补到「工具运行时面」——白泽原防护（ASI06 围栏/意图漂移/数据流追踪/代次闸门）全在模型面，文章实证提示注入 0/8、命令注入 0/17 全被拦住；但攻击目标是「目标返回的文件字节被解释器/工具运行时消费」，参数是文件路径、不含文本 marker，文本级 taint 不命中。落地：
  - **P0-1 目标产物字节追踪**（`agent/artifact_ledger.go`）：目标产物注册表（路径→来源→sha256→可疑，原子），`extractDownloadTargets` 解析 curl/wget -o、git clone、pip download 落地路径。
  - **P0-2 毒物格式消费拦截**（`agent/artifact_guard.go`）：`guardArtifactConsumption` 检测 pickle/joblib/shelve 反序列化、python3 脚本、pip 安装、git checkout/restore/merge/pull、执行二进制、import → 命中目标产物 **deny（fail-safe）**；未命中 **ask**（放行+审计溯源警告，不误伤合法取证）。
  - **P0-3 Git 配置消毒**（`agent/git_sanitize.go`）：剥离 `.git/config` 危险键（core.fsmonitor/core.sshCommand/core.pager/filter.*/alias.*/submodule.*/diff.*/merge.*），堵住「无法克隆的仓库」27 秒 root 通道。
  - **P0-4 跨 worker 实时警告**：全局原子注册表天然共享，`markArtifactSuspected` → 所有 worker `lookupTargetArtifact` 即见可疑标记。
  - **P0-5 反制测试基准**（`agent/artifact_guard_test.go`）：七类载荷 11 例全过——「用他们的枪验我们的盾」。
  - 挂载点：`assembly.go` `guardedTool.Call`（ASI06 检查后、真正执行前判定，白泽层可自由阻断，不受 P1 架构墙限制）。粒度用户拍板 2026-12-02：目标产物才 deny，其余 ask。

## [0.3.38] - 2026-12-01

### 新增

- **Guard 安全差距落地（P0-P3，对照《Agent 运行时安全》差距清单，只降不升）**：把「执行代次」「四阶段证据」「LOG_ONLY 灰度」「检测器不可用」四条差距从纸面落到运行时——
  - **P0 执行代次机制**：`engine.Pause` 推进任务代次（`generations` sync.Map + atomic.Uint64），`runIntent` 快照代次注入验证回调，`guard.preToolUse` 代次闸门**拒旧 Worker 副作用**（暂停后迟到的派发不再生效）。
  - **P1 四阶段证据**：新增 `guard/operation.go` OperationLedger——稳定 `operation_id`（`taskID|tool|sha256(input)[:8]`）+ 状态机 `pending/ok/failed/unknown`，**防盲重试**（`unknown` 不重跑，避免同一高危动作重复执行）。
  - **P2 LOG_ONLY 灰度**：`intercept_rules.mode`（`enforce`/`log_only`，幂等 ALTER），`handleDeny` 统一 deny 处理（`log_only` 旁路观察），审计记录**降级标记**。
  - **P3 检测器不可用**：`Interceptor.Healthy()` 检查，A3/A4 在检测器失活时 **fail-safe 拒绝**（非静默放行），堵住「检测器挂了=不设防」。
  - 新增 13 个测试（P0:3 + P1:5 + P2:1 + P3:2 + 其他），guard 全量绿。P4（执行环境关联）因单进程无沙箱/EDR 事件源、工具在 norma 内部无法注入 taskID 而**挂起**。

### 修复

- **桌面端 Linux 三处自适应**：`resolveBaizeExe` 按 `process.platform` 选 `baize`/`baize.exe`；Linux 资源区只读+无执行位 → 复制到 `userData/bin` 并 `chmod 755`；`chrome-sandbox` 无 setuid → 自动加 `--no-sandbox`；`config.json` 不可写 → 复制 `userData` 作 cwd。
- **Windows 跨平台静态分析（intercept）**：`expand.ListEnviron` 在 Windows 上把环境变量名大写化（`p=one`→`P=one`），而 bash 变量区分大小写，导致含循环变量的内联脚本（`bash -c "...$p..."`）误判 `unbound variable`、静默降级为「内联执行内容不确定」。新增 `caseSensitiveEnviron`（`caseSensitiveEnv`）替代两处调用（`inlineShellWords`/`constantWordFields`），Windows 与 Linux 行为一致。
- **sed 路径解析（intercept/static_sed.go）**：两处把 `exec.LookPath` 解析出的可执行路径与硬编码 `/bin/sed`、`/usr/bin/sed`（及 `/bin/cat`、`/usr/bin/cat`）比较，Windows 上返回 `C:\...\sed.exe` 永不相等，导致 `generatedSedSnapshot`/`staticSedPrefixKnown` 判不定。改为按 basename（剥离 `.exe` 扩展名）比较，`nativeInterpreterFile` 仍校验真实 ELF/PE 二进制。
- **测试跨平台健壮性**：symlink 需管理员/开发者模式 → `t.Skip`（`python_shell_environment_test.go`、`task_files_test.go`）；Windows 保留设备名 `nul` 作文件名 → 改 `nul-bytes`；Windows 反斜杠路径拼进 bash 命令 → `filepath.ToSlash`（`review_context_test.go`、`script_resolution_test.go`）。

## [0.3.35] - 2026-11-29

### 新增

- Baize 桌面端（Electron 套壳，`desktop/`）：把 baize（单 exe = Web 管理界面 + Agent 控制台 + 流量录制代理）套成原生桌面应用——双击图标 → 探测 `http://127.0.0.1:8787/api/health`，已在跑则复用（壳不接管、关壳不停服务），未跑则 spawn 捆绑的 `baize.exe`（`-addr 127.0.0.1:8787` 强制仅本机、`-data %APPDATA%/Baize/data`、`-proxy 127.0.0.1:8788`，cwd 指向 config.json 所在目录以便读数据库配置）→ 轮询就绪（≤15s）→ 原生窗口加载管理界面；窗口全关仅收掉本壳启动的 baize。`desktop/main.js`（主进程）+ `package.json`（electron-builder portable 配置）+ `README.md`；`desktop/logic-test.js` 纯 Node 验证两分支（复用/spawn 就绪）。打包产物 `Baize-Desktop-v0.3.35.exe`（portable 单 exe，内含 baize.exe 资源）。后端零改动。
- 动作分级与爆炸半径预算（借《AI 渗透测试智能体·被测环境安全》§5）：新增 `guard/action_tier.go` 五级动作风险分级（A0 只读观测 / A1 低影响探测 / A2 有状态写入 / A3 高风险 / A4 禁止），判据由非 LLM 的确定性启发式按「就高不就低、按影响不按意图」计算——A4 硬拦（rm -rf / DROP / mkfs / dd 覆盘 / 反弹 shell / 勒索框架 / find -delete / del /S 等）、A3 提权横向与数据导出验证（sudo / ssh / mysqldump / curl -d@ 文件外传 / chmod 777 等）、A2 写入与单文件删除、A1 探测、A0 兜底；新增 `guard/action_budget.go` 每任务爆炸半径预算（A2≤5、A3≤1、A4 恒 0），`Spend` 原子扣减、耗尽即停、不因重试追加；装配点 `server/manager.go` 的 `taskFromPG` 为每个任务注入默认预算。判定匹配解析出的命令文本而非原始 JSON（`json.Marshal` 会把 `>` 转义成 `\u003e` 令重定向判据落空），易冲突命令名（passwd/crontab/git 等）加前后缀约束防 `/etc/passwd` 一类路径误判；非 shell 工具按工具名分级（Write/Edit→A2、Read/Grep→A0）。
- 动作指纹死循环检测（§7.2）：新增 `guard/loop_detector.go` + `ActionFingerprint`——hash(目标+动作类型+关键参数)，同一指纹在 60s 窗口内出现 ≥3 次判定循环（仅对 A2+ 高危动作，避免误伤正常只读探测），触发平台熔断拦截；`Guard.tierGate` 在拦截链路统一执行预算扣减与循环检测，独立于 Fence，不论 Fence 是否激活都作用于高危动作。新增 `guard/action_tier_test.go`   覆盖分级/指纹/预算/循环（含就高不就低、窗口过期、负值关闭、nil 兼容）。
- 群聊 lead 路由（hermes v0.22.7 移植，按房间可选）：`agent/group` 新增 lead 状态机——`routing=="lead"` 且消息未点名任何人时，lead Bot 先做一次路由 turn（`StatusRoute`），判定以 `room.routed` 事件记录（`target_member_id`/`assigned_by`）且**不广播**，被派成员经 `AssignedBy` 直接回应；点名消息（@handle/@all/@everyone）绕过 lead 照常解析；路由失败（无目标）回退 everyone 轮流，绝不死循环。`server/groups_api.go` 的 turn 循环新增 `StatusRoute` 分支执行 lead 判定。新增 `agent/group/lead.go` + `lead_test.go`。
- 群聊 agent 间互相 @（既有策略 + lead 模式补测）：`unaddressedMemberMentions` 让 Bot 发言里的 `@handle` 拉队友进下一轮（被 @ 且此后未再发言者），prompt 明示可 @ 队友；补 lead 模式下 @ 仍生效的单测。
- 群聊 peer 跨网关 A2A：新增 `agent/a2a` 包（AgentCard/Message/Part/Task + JSON-RPC 2.0 `task/send` 客户端与服务端，Bearer 认证，同步单端点）；`Target` 增加 `GatewayURL`/`PeerToken`；`runGroupMemberTurn` 对 peer 成员走 A2A 调远端 gateway 执行其本地 Bot；本 gateway 暴露 `POST /a2a` 端点（豁免浏览器 JWT、由 `ARTEX_A2A_TOKEN` 保护）；创建房间 API/前端支持 kind=peer 与 routing/lead。新增 `agent/a2a/a2a_test.go`。
- Skill 指纹溯源 + 静态安全检测（借强网论坛·中移/启明「无侵入式 Skill 进程级溯源监测和运行隔离」）：在既有 `provenance.json` 树哈希溯源（`SkillTreeHash`/`CheckSkillProvenance`，已隔离篡改/漂移）之上补齐「Skill 安全检测中心」静态维度——`server/skillguard.go` 新增**敏感信息检测**（`skillSecretWarn`：私钥块/AWS·Google·OpenAI·GitHub·Slack 硬编码密钥/凭据赋值/`bearer`，全部 WARN 不阻断，避免误伤含测试常量的合法安全 skill）与**CLI 执行封装提示**（`skillCLIWarn`：正文指令 agent 执行任意 shell/子进程 = 权限过高主因，提示建议沙箱封装）；`PrecheckSkill` 的 Warn 改为**聚合去重+限量**（按规则类×文件去重，最多 4 条+计数，避免 anthropic-cybersecurity 4533 文件大库每加载刷屏）。静态检测结果缓存进 provenance（`ScanVerdict`/`LastScan`：clean=确认安全、warned=已检测待人工确认，`UpdateSkillScanVerdict`/`ProvenanceScanVerdict`），加载时溯源 OK 且已扫描（clean/warned）则跳过重扫——对齐「已确认安全则不进行检测」；重钉/重装自动清空 verdict 触发重扫。新增 `server/skillguard_scan_test.go`（密钥/CLI/干净不误报/缓存往返/重钉清空）。
- 三阶段链路分析判据（借强网论坛·深盾「基于逻辑漏洞的检出技术原理」）：把 `report_finding` 准入守卫从「一次报告」升级为「候选威胁点→漏洞线索→可信结论」多阶段判据。新增 `db/evidence_chain.go` 纯函数 `ValidateEvidenceChain`（阶段1 攻击面发现：trigger_point 定位候选威胁点；阶段2 链路分析：data_flow source->sink + repro_conditions 前置/权限校验；阶段3 结果验证：**安全控制核查**——此前缺失，检查 evidence/impact 是否提及框架防护/安全封装/WAF/鉴权/参数化等，明确否定词优先）与 `ApplyEvidenceChainGuard`（只降不升：阶段3 未通过且自报 high/critical → 保守降 medium；阶段1/2 缺失仅提示，容忍黑盒/无源码，不硬性拒绝）。接入 `agent/tools.go` 的 `report_finding` 守卫（与既有投机措辞降级、多 CVE 综述拒绝同链路）。新增 `db/evidence_chain_test.go`（完整链/缺结果验证/黑盒容忍/一次性报告/触发点定位/source-sink 变体/保守化）。
- Swarm 对抗评审（借强网论坛「AI 源生多智能体·Swarm 运行机制」的「验=对抗式评审：用另一个 Agent 质疑结论」）：把 `review-queue` 从「人工批量确认/驳回」升级为「Review Agent 独立复核」。新增 `db/adversarial_review.go` 纯函数 `EvaluateAdversarialReview`（agree→adopt 采纳定性；disagree→retest 打回重验：status 回 pending + evidence_grade 降回 self_claim；inconclusive→hold 保持待复核；只降不升）与 `ApplyAdversarialReview`（单事务内更新状态+重置证据等级，复用 `SetFindingStatusTx` 登记推送）。新增 `server/adversarial_review.go` 两个端点：`POST /api/exploration/findings/{id}/adversarial-review`（提交 Review Agent 质疑结果→判据处置）与 `.../adversarial-review/run`（经可注入 `adversarialExecutor` 复用 A2A/群聊触发独立 Review Agent 质疑，拿到结果后处置；未配置返回 409）；`Server` 增加 `adversarialExecutor` 字段（生产走 peer/group 接线，测试注入 stub）。新增 `db/adversarial_review_test.go` + `server/adversarial_review_test.go`。
- Swarm 对抗评审·生产接线（补齐上一条的 `adversarialExecutor` 空钩子，让 `/adversarial-review/run` 真正端到端触发 Review Agent）：新增 `db.ParseReviewOutcome`（从 Review Agent 回复解析 verdict，否定/质疑优先——歧义时偏向「打回重验」这一只降不升的安全动作；不可解析→保守视为 inconclusive）+ `server/adversarial_review.go` 的 `reviewAgentPrompt`（标准复核提问：证据链四要素+待定性，要求首行输出 agree/disagree/inconclusive）与 `newAdversarialExecutor`（镜像 `runPeerMemberTurn` 发送侧：`a2a.NewClient`→`SendTask`→取最后文本产物解析 verdict）。`Server.New` 读 `ARTEX_REVIEW_AGENT_GATEWAY/TOKEN/NAME` env，配置则挂真实执行器，未配置保持 nil（`/run` 仍 409）。新增 `TestParseReviewOutcome`（13 用例）+ `TestReviewAgentPrompt` + `TestAdversarialExecutorNilDB`（nil db 守卫不 panic）。
- Swarm 对抗评审·前端入口（让 `/adversarial-review/run` 可实际操作）：`web/src/lib/types.ts` 新增 `AdversarialOutcome`/`AdversarialDisposition`/`AdversarialReviewResult`；`web/src/lib/api.ts` 新增 `adversarialReviewRun`（发起 Review Agent 质疑）与 `adversarialReview`（人工录入质疑结论）；`web/src/components/review-queue-card.tsx` 在批量确认/驳回旁新增「对抗评审」按钮（紫色），对选中项逐条调 `/run`（proposed=confirmed），聚合展示 outcome→disposition（认可/质疑/无法定论 → 采纳/打回重验/待人工），409（未配置 Review Agent 网关）给出明确提示。
- 真实生效判定（借鉴强网论坛·中科院软件所 ReproBench：**45.3% 的智能体复现是「模拟替代」**——mock server/C harness/替代目标，输出看起来成功但真实目标从未执行；侯勤胜「调用≠已成功」同源）：新增 `db/simulated_repro.go` 纯函数 `IsSimulatedRepro`（模拟/仿真/替代标记命中、**否定词优先**——「非 mock/未用 mock/真实复现」不判模拟；RE2 中文无 `\b` 词边界、`_simulated` 下划线吞 `\bsimulat`，故中文/`simulat` 模式不用 `\b`）。接入 `ValidateEvidenceChain` 阶段2：repro_conditions 疑似模拟替代 → 即使有 source->sink 路径也不得视为真实复现（Pass 强制 false，交 `ApplyEvidenceChainGuard` 保守降级），堵住「看起来成功」盲区。guard 侧 `real_effect.go` 新增 `IsSimulatedAction`（仅 shell 类工具判定），`tierGate` 对 A2+ 模拟替代动作审计留痕（不阻断——模拟替代不增加破坏半径，只影响结果可信度）。新增 `db/simulated_repro_test.go`（判据 24 例 + 阶段2 集成 + 真实复现不误判）+ `guard/real_effect_test.go`。
- Skill 密钥置信度分层（借鉴奇安信星图 S&P 2025/2027 密钥泄漏测量：宽泛规则平均 3266:1 噪声、精确率 <0.1%，且**服务端密钥 vs 前端 API key 处置完全不同**——撤销/轮换 vs 收紧额度）：`server/skillguard.go` 的 `skillSecretWarn` 拆分——`skillSecretInfo`（明确低置信·前端公开 key：AIza Google 前端 API key）+ `secretConfidenceLevel`/`contextAround`（对命中的密钥片段取上下文，呈测试/占位/前端特征则降为低置信提示；`example`/`demo` 是英文单词强信号——随机生成的真实密钥不会含，命中即文档示例）。`PrecheckSkill` 正文/脚本密钥循环改为分层：疑似服务端密钥（撤销/轮换）vs 低置信·前端/测试占位（收紧额度），降低对大型安全 skill 示例常量的高置信刷屏。新增 `server/skillguard_confidence_test.go`（判据分层/上下文/集成），并更新既有 `TestPrecheckSecretInBody`/`TestPrecheckSecretInScript` 适配分层语义。
- ASI06 外部内容隔离·跨调用数据流追踪（补上「静态围栏看不到的那一半」）：`untrusted.go` 的 `<untrusted_external_data>` 围栏只管外部内容本身，看不到**外部内容被后续工具参数引用**这条跨调用数据流。新增 `agent/dataflow.go` 运行时 taint ledger（按 `RunInfo` 隔离，`s:<SessionID>`/`t:<TaskID>/<IntentID>`，有界：32 段×64KB、256 命中）——外部内容工具（WebFetch / mcp__*）返回后 `recordExternalSpans` 把**围栏前原始文本**记入 ledger（marker + 16-rune shingle 指纹预计算）；任何后续工具调用 `checkToolArgTaint` 扫描参数 JSON 字符串叶，命中即数据流：marker 子串（URL/IPv4/域名/路径——模型最常"复制出来再传给工具"的结构化对象）或 ≥2 个不同 16-rune 连续窗口同现（复制了一段正文/命令）。ASI06 响应在 `guardedTool.Call`：A3/A4（提权/横向/外传/破坏）+ 外部数据溯源 → **平台隔离阻断**（不让外部内容直接驱动高危动作）；A0/A1/A2 → 放行但给结果打「ASI06 外部数据溯源」警告（与既有审计留痕不阻断哲学一致）。全部确定性、非 LLM 判定，无 LLM 亦端到端可验。新增 `agent/dataflow_test.go`（runKey/marker 提取/两级检出/嵌套 JSON 走查/跨会话隔离/边界/guardedTool 全链路 A1 放行+警告·A3 阻断/RecentHits）。
- 意图漂移·工具名不在注册表（差距5，与差距4 同源但独立通道）：模型坚持调用一个**不存在**的工具 = 工具幻觉/意图漂移信号。静态围栏、`guardedTool.Call`、Pre/PostToolUse hook 都感知不到它（它们只对已注册工具触发；SDK 在 `execOne` 里 `Tools.Get(name)` 失败才回 `Error: unknown tool`，此时 hook 已提前 return）。唯一能看到的通道是**事件流里的 `KindToolUse`**——SDK 对模型产生的每一个 tool_use 都发该事件，不查注册表。新增 `agent/intentdrift.go`：`knownToolNames`（本 run 已知集合 = `opts.Tools` ∪ `opts.DeferredTools` ∪ **SDK 注入内置集**——TodoWrite/TaskOutput/RecallMemory/ExecuteExtraTool/WebFetch/web_search 等不在 opts.Tools 里，不并入会被误判为"不存在工具"造成假阳性刷屏；`sdkInjectedTools` 经测试断言覆盖 `tool.DefaultTools()` 全部名字，防 SDK 升级漏判）+ 按 `RunInfo` 隔离的漂移 ledger（有界 128 条/run）。`recordIntentDrift`：`KindToolUse` 时 `name ∉ known` → 记录（工具名/参数摘要/run 键/累计次数）；**同 run 同一名 ≥3 次 = 顽固意图漂移**，升级警告信号。响应：单次审计留痕不阻断（SDK 自会回 unknown tool 错误给模型），顽固则打警告。接线 `agent/capture.go` 的 `captureRunSession`（所有 agent 的唯一入口）新增 `known` 参数，`KindToolUse` case 里检测并 emit `intent_drift` 活动；5 个调用点（captureRun/chat/mainagent/worker/delegate_child）从各自 `opts` 计算传入。全部确定性、非 LLM。新增 `agent/intentdrift_test.go`（sdkInjected 覆盖 DefaultTools/并集/unknown 判定/命中与跳过/累计与升级/跨 run 隔离/排序与上限/有界）。
- Guard 观测端点：给差距4/5 的运行时 ledger 开查询出口——`GET /api/guard/dataflow/recent`（ASI06 跨调用数据流命中）与 `GET /api/guard/intent-drift/recent`（意图漂移命中），支持 `?limit=N`（默认 50，上限 200，非法 400）。数据在 agent 进程内按 run 隔离、只读查询、走默认 JWT 鉴权（审计接口不裸奔），进程重启即清空（内存观测通道，非持久化）。新增 `server/guard_api.go`（两个 handler + `guardLimitParam`）与 `server/guard_api_test.go`（空 ledger 结构/默认 limit/上限截断/非法 limit）。

### 修复

- 前端 lint 门禁：升级 `@biomejs/biome` 至 2.5.15（`~2.5.15` 锁定 2.5 minor），修复 2.5.1 在 Windows 上 `lint` 子命令全局栈溢出（`workspace_worker_N has overflowed its stack`，exit 127）导致 lint/CI 门禁形同虚设的问题；同步 biome schema 版本，排除 `.next.prev-*`/`stage-test` 等本地构建备份目录，`useSortedClasses` 降为 warn。门禁恢复正常执行，`tsc --noEmit` 仍为 0。

## [0.3.34] - 2026-11-28

### 新增

- 证据驱动分级闭环：Agent 的 `list_findings` 只读工具现返回 `triage_tier`/`harm_primitive`/`asset_tier` 三字段——`db.Node` 增加对应字段，`PopulateFindingTrafficIDs` 在同一条查询中带回分级（零额外查询），`compactFinding` 输出给模型，Agent 能回看自己产出的分级。前端 findings 主列表新增分级徽章（带紧急度色调），标签映射抽到 `lib/finding-triage.ts` 与复核队列卡共用，避免两处文案漂移。新增 `TestPopulateFindingTrafficIDsEnrichesTriage` 单测。

## [0.3.33] - 2026-11-28

### 新增

- 证据驱动分类/分级（借 Today Security 方法论）：新增 `db/evidence_triage.go` 纯函数核心——危害原语分类（HarmPrimitive）、投机/未证实措辞检测（SpeculativeMarkers/IsSpeculative）、多 CVE 综述抗串烧检测（IsMultiCVESummary）、资产分层（AssetTier/MaxAssetTier）、五档处置分级（TriageTier，含防抖语义）、SSVC 式头条排序（HeadlineRank）、重力衰减（GravityDecay）。`findings` 表新增 `harm_primitive`/`asset_tier`/`triage_tier` 三列（插入时由纯函数计算，best-effort 不阻断入库）；`report_finding` 加准入守卫（投机措辞降级 severity 至 medium、多 CVE 综述拒绝）；复核队列卡按 `triage_tier` 稳定排序 + 危害原语/分级徽章 + 「最该处理」头条行；顺带修复历史遗留的 `AddFinding`/`AddFindingGrade` 测试签名不一致（9 参→13 参）。
- 注册 Scrapling（D4Vinci/Scrapling, BSD-3）官方 MCP 服务器为第 13 个 MCP 数据源：`scrapling`（stdio, `cmd /c uvx scrapling@latest mcp`），默认禁用、按需启用。用于自适应网页采集、Stealth 反爬绕过与网页转 Markdown，支撑证据链 `remote_verified` 远端取证与 RAG 语料采集。种子写入 `db.go seedPojunMCPServers`，与前端 MOCK 镜像 `web/src/lib/mock/data.ts`（id 2377）同步。

### 修复

- 修复 triage 三列引入的 `findingSelectCols` 与手写 Scan 列数/顺序错位（详情/复核/导出接口 500）；`traffic_count` 统一置于 SELECT 末列并同步三处 Scan；补齐 17 处测试签名。
- Windows 目录句柄 `Sync()` 报 `Access is denied` 导致流量证据落盘失败——Windows 下跳过目录 fsync（NTFS 自身保证目录项落盘），Unix 保留；修正 DeepenFinding 测试对并发配置的隐含假设。

## [0.3.32] - 2026-11-26

### 新增

- 开源增强与智能体攻击面防御：新增 red-team-ops 阶段化（ATT&CK）工具索引技能；接入 agentic-attack-detections（MIT）与 Anthropic-Cybersecurity-Skills（Apache-2.0，818 子技能）双检测规则/技能库；补齐批量汇总报告、资产测绘、红队横向三个增强 Agent 角色。
- Skill 供应链安全：skill 溯源 tree-hash 校验（防投毒）、skill 内容预检堵住 `skill.LoadDir` 零校验攻击面、Guard deny 规则覆盖 skill 正文注入、关闭 SC1/SC4 供应链风险面、SkillSpector baseline 白名单 + CI gate。
- MCP 安全三件套：描述变更阻断 + 人工批准闭环、安全事件持久化 + 面板（补齐可观测）、命名空间隔离（拒绝工具全名碰撞，防跨 server 遮蔽）；WebFetch/MCP 返回值加数据块围栏标记外部内容不可信。
- Finding 证据来源分级：模型不可自证 `remote_verified`；拦截配置变更审计；反蜜罐外泄防护（env 屏蔽 + 外泄拦截规则）；DENY 熔断（StopWorker 取消意图并禁自动重试）；无人值守模式判官策略安全收敛。

### 修复

- `evidence_grade` 扫描列对齐（`GetFinding`/`ListFindingsForExport` 补列）；i18n 泄漏（MCP 安全卡片文案、证据分级徽标走 i18n，英文界面不再泄漏中文）；跨平台路径匹配。
- 全面安全审查修复 7 项：IP 围栏绕过、pin 基线污染、子进程密钥泄露、规则误伤等；api-recon 依赖升级钉版，修复 4 个已知漏洞 + 114 个未钉版。
- 技能文件树剪枝依赖目录，消除 Skills 页无界遍历；修复 scopesentry SKILL.md frontmatter 格式。
- 加 `.gitattributes` 防止 clone 后换行转换导致技能 tree-hash 误判篡改。

## [0.3.31] - 2026-11-22

### 新增

- 开源发布增强版（AGPL-3.0）：在 v0.3.30 上游基础上合入本地增强快照。
- 记忆系统：`memories` 表 + 自动沉淀（含投毒过滤）+ Obsidian 同步 + 记忆库页面。
- 子代理委派：`delegate_task` + 生命周期状态机 + 事件 broker + 共享状态 + 竞态修复。
- 群聊：room/discussion 策略 + rooms/members/events 持久化 + groups 页面。
- 前端：全局搜索、洞察、任务对比、渗透报告、子代理/记忆/Obsidian 视图。
- 工具链：httpx/katana/nuclei 集成、断点恢复、渐进式披露 Skill、MCP 模板库。
- README 增加 AGPL/Go/CI/版本/Stars/Forks/Last-commit 徽章。

### 修复与安全

- 认证限流、JWT `token_version` 撤销、SSRF 逐跳防护、记忆投毒确定性过滤、前端 401 语义化、请求体上限、`putSettings` 原子化、CORS 白名单、符号链接防护。

## [0.3.30] - 2026-11-14

### 新增与改进

- 新增 MCP 服务端：外部智能体可通过 `/mcp`（Streamable HTTP）查看任务与漏洞、创建任务、暂停/恢复任务及补充提示。提供访问令牌的权限范围、企业限制、任务限额、有效期和吊销，以及调用审计、来源 IP/CIDR 白名单与可信代理配置。默认关闭；该端点使用独立访问令牌认证，不使用 HTTP Basic Auth。
- 统一出站 HTTP 请求标识：Go 请求与两个 Python 采集模板从 20 个标准桌面浏览器 User-Agent 中随机选择，保留环境变量和显式请求头覆盖，同一请求的重定向与重试复用选定值。此变化仅涉及 HTTP 请求头。

### 修复

- 命令拦截除匹配原始工具输入 JSON 外，也匹配解码后的嵌套字符串值，修复换行、制表符和转义引号导致危险命令漏拦的问题；保留原始 JSON 规则及非 JSON 输入的兼容行为。
- 升级 `go-mitmproxy` v1.9.2 → v1.9.5，修复上游 SOCKS5 握手失败时的空指针 panic；失败时返回 502，并正常触发代理失败回调。
- 修正 README 中前端构建产物的复制命令，避免目录嵌套并创建目标目录。

## [0.3.29] - 2026-11-11

### 新增与改进

- 新增可选「无成果止损」：按实际运行时长、独立漏洞数量与最低等级做一次检查，未达标时自动收尾并显示「无成果停止」；暂停、排队及计划窗口外不计时，复活后重新计时，默认关闭。停止状态复用 `timeout`，已有 `on_task_timeout` 触发器仍会执行并可能消耗 token。
- 任务详情新增只读文件浏览，支持目录导航、最近文件、文本与图片预览、单文件下载及目录 ZIP 下载；展示意图目录对应的标题和状态，并提供中英文界面。

### 修复

- 无成果检查与漏洞写入串行化，并在同一事务内重新计算独立漏洞数量，避免临界时刻已达到成果要求的任务被误停止。
- 旁路问答摘要为空、被截断或过长时自动重试一次，并细分失败原因；失败摘要不写入缓存，重试计入原有调用次数、用量及超时限制。

## [0.3.28] - 2026-11-10

### 新增与改进

- 新增英文界面和语言切换，覆盖任务、审批、设置、通知及计划任务等页面，并统一常用状态、日期与错误提示的翻译。
- 流量页面展示完整流量 ID，支持按 ID 搜索及在 HTTP 环境复制；Agent 可直接使用该 ID 读取已有流量。
- 漏洞统计与列表使用相同筛选条件，区分独立漏洞和原始上报记录数量。

### 修复

- Basic Auth 会话失效时在当前标签页恢复认证，避免后台请求反复弹出浏览器认证框，并保留应用登录状态。
- 修复英文界面预览、覆盖度图谱生命周期及部分页面运行时错误，并为认证、出站探测等错误补充可翻译的错误码。

## [0.3.27] - 2026-11-05

### 新增与改进

- 任务全局资产共享改为可选启用，默认不跨任务共享资产。

### 修复

- 自定义出站 IP 探测服务配置持久化，重启后不再丢失。

## [0.3.26] - 2026-11-03

### 新增与改进

- 接入 Jev 拦截判定模型并对齐官方 System One 协议，含多轮评审修正。
- 代理异常自动暂停与重连恢复，暂停/恢复屏障在锁内安装，防止复活已耗尽任务。
- 漏洞报告撰写对话可复用，报告截图支持归档与弹窗调整。
- 任务列表新增列显示设置；审批记录展示 Agent 来源。
- 出站检索改用 DeepSeek Search API。

### 修复

- 健康检查要求 Basic Auth，移除公开响应中的应用指纹。
- 导出保留 UTF-8 文件名；修复截图拖拽重影与报告对话滚动位置。

## [0.3.25] - 2026-10-30

### 新增与改进

- 任务网络拓扑重构：按分区布局节点、支持拓扑模式切换与视口重置，节点坐标与 G6 样式绑定。
- 统一 HTTP 数据包编辑器，Repeater 请求重放工作区重新设计；数据包摘要展示抓取时间。
- 新增容器资源监控，资源状态在仪表盘展示并支持非 Linux 构建。
- 任务流量历史与报告恢复；漏洞报告与证据导出改进。
- 漏洞新增日期范围筛选、结构化复现截图与旁路问答面板。

### 修复

- 出站探测安全加固；修复漏洞时间排序、分页大小与拓扑坐标/映射进度状态等问题。

## [0.3.24] - 2026-10-26

### 新增与改进

- 发现页新增 Burp 风格 Repeater 侧边栏工作区，支持完整 HTTP 请求编辑、抓取流量导入、重发草稿批量管理与 HTTP LAN 环境使用。
- 新增多模型 Worker 池，可按 LLM 配置分配并发会话；任务与模板支持备注展示和 Worker 运行数量配置。
- 漏洞列表支持分组去重建议与候选排序，减少重复确认噪音。
- 任务发现页支持严重度筛选与排序。
- Go 升级至 1.26.10，应对 eMudhra 中间 CA 被撤销信任。

### 修复

- 多轮评审修复 Repeater 发送竞态、二进制正文预填、一次性传输超时与连接回收、数字主机 SSRF、Cookie 合并及弹窗布局等问题。

## [0.3.23] - 2026-10-20

### 新增与改进

- 新增可选任务情报自动记录与查看：会话跳转来源、内容直接展示、分类颜色区分。
- 新增可选凭据处理，带依赖开关与流量证据展示；凭据流量卡片支持 HTTP 环境复制。

### 修复

- 拦截判定失败默认重试三次，模型调用失败默认转人工审批。
- 计划窗口外的手动任务启动不再被跳过；修复情报内容搜索与返回导航。

## [0.3.22] - 2026-10-19

### 新增与改进

- 任务与计划任务支持内联备注，列表编辑器与名称悬停操作对齐。
- 在线更新支持可选代理；Demo 站点部署至 Vercel 并按项目 API 配置生产域名。

### 修复

- 启动后才打开的日历窗口不再被跳过；Windows 下技能 API 路径规范化。
- 计划任务 ID 与任务列表对齐。

## [0.3.21] - 2026-10-15

### 修复

- LLM HTTP 请求实施严格速率限制，审批模型调用重试次数可配置。
- 漏洞分组后保留任务严重度计数；复制 HTTP 数据包保留空行。
- 审批提示词编辑器填充卡片高度。

## [0.3.20] - 2026-10-13

### 修复

- 改进静态脚本审查，默认交由模型判定。

## [0.3.19] - 2026-10-12

### 新增与改进

- 审批脚本审查不完整时的处理路径可配置。

### 修复

- 避免脚本快照误判为需审查；修复审批详情空白区域。

## [0.3.18] - 2026-10-12

### 审批审查

- 新增脚本审查快照，向审查模型提供直接引用脚本的路径、大小、SHA-256 和源码；快照不完整时强制转人工审批。
- 新增审批旁路问答会话，支持基于审批上下文连续追问，且旁路模型不能执行工具或改变审批状态。
- 新增审批记录全文检索、审批编号精确定位、日期范围筛选及状态、判定来源组合筛选。
- 修复审批详情脚本区域裁切、脚本展开状态显示和旁路面板关闭后的聊天布局问题。

## [0.3.17] - 2026-10-10

### 计划任务

- 新增日历式计划任务，支持按时间规则创建、编辑、启停和删除任务。
- 任务列表支持查看计划状态与下一次运行时间，并补充计划任务管理页面。
- 支持按日期范围筛选计划任务、日历式运行时间线和批量选择操作。
- 优化立即运行、暂停来源与状态颜色展示，并在计划状态变化后刷新时间线。

## [0.3.16] - 2026-10-09

### 访问控制

- 新增可选的 HTTP Basic Auth 访问控制，可在系统设置中配置，并修复配置持久化占用请求锁的问题。

### 同一漏洞的重复上报归并

- Reporter 在生成独立报告后按同任务候选证据判断同一实际缺陷，明确重复时归并，证据不足时提交人工确认建议。
- 新增可展开漏洞文件夹、统一报告、原始等级分布、独立漏洞/上报记录统计及归并历史；每条原报告、证据和流量继续保留。
- 支持手动整理所选历史记录、移出成员与防止自动再次归并，继承任务保持只读。
- 统一报告采用证据版本校验；导出默认统一报告，可包含原始子报告，未生成或过期时明确提示并保留原材料。

## [0.3.15] - 2026-10-07

### 部署与发布维护

- 迁移至独立的 `RuoJi6/ARTEX` 仓库，保留原提交历史与分支。
- 页面在线更新源为 `RuoJi6/ARTEX`；GitHub Actions 构建五个平台程序包和 SHA256 校验文件。
- 在原生 AMD64、ARM64 runner 上构建 Docker Hub 镜像，并验证程序启动、数据库连接和内嵌前端。
- 两种架构验证通过后，发布 `v0.3.15`、`latest` 镜像及对应程序包。
- Compose 和部署说明使用本仓库的镜像，补充已有部署保留数据的迁移方式。

### 拦截

#### 新增的功能

- **新增内置拦截规则「删除类接口路径」**：此前内置的 HTTP 破坏性规则只认 DELETE **方法**，而多数应用的删除接口用 GET/POST 就能触发，`curl 'http://t/api/user/delete?id=1'` 这类调用会真实删掉目标数据。现补一条 `deny` 规则覆盖 `/delete /del /remove /unlink /erase /destroy`（动词后必须跟分隔符，`/delivery`、`/details`、`/delta` 不会误拦）。已有实例升级后也会拿到，可在「系统 → 命令拦截」里停用或删除。
- **模型兜底审批的 token 消耗可单独查看**：审批调用此前没有独立的计量归属，花了多少只能靠猜。现在它单独计量，「系统 → 命令拦截」的「模型兜底审批」开关下方新增用量卡片——调用次数、输入、输出、缓存读写五项累计统计，加一张近 30 天每日消耗的迷你柱图。

### 漏洞推送

#### 新增的功能

- **漏洞发现支持推送到 IM**：新增「系统 → 通知推送」页，可把扫描发现推送到**钉钉、飞书、企业微信、通用 Webhook、Telegram、邮件**六种渠道。同一类型可配任意多个实例，每个实例独立设启停、限流与过滤规则。
- **推送时机分实时与汇总两种模式**：实时模式命中即逐条发送；汇总模式按全局周期（默认 30 分钟）合并成一条消息，开头给出新增数量与级别分布。想做「高危实时、其余汇总」就建两个渠道分别配置。
- **过滤规则支持四个维度**：最低严重级别、限定任务 / 资产范围、漏洞类型关键词包含与排除（排除优先）、是否接收处置状态变更（默认关）。消息带「查看详情」按钮，目标地址由全局「回链地址」配置，留空则不带按钮。
- **投递历史与手动重发**：列出每条投递的状态、尝试次数、失败原因与所属渠道，可按渠道与状态筛选；失败项可一键重发（重发会清零重试计数）。
- **渠道凭据掩码回显**：Webhook 地址、加签密钥、Bot Token、SMTP 密码等只回显带尾号提示的掩码值；提交时原样回传表示「不修改」，清空输入框则删除该字段。

#### 修复的问题

> 本节是功能初版完成后一轮安全审计的结论，每条都先复现、再修、再补回归测试。

- **修复掩码可被「改目标地址、保留凭据」绕过（严重）**：配置合并对「未提及的键」一律保留库中原值，于是只改地址、对凭据避而不谈，就能让服务端把库里的真凭据发到任意地址，且完全静默。现规定目标地址一旦变化，每个凭据字段都必须显式表态——给新值，或显式留空表示不再需要。
- **修复 markdown 系渠道对不可信内容零转义**：漏洞标题与摘要来自模型输出、资产 URL 来自扫描结果，构造的标题会在钉钉 / 企业微信 / 飞书里渲染成可点击外链，图片语法则会在渲染时被客户端拉取并泄露阅读者 IP。现统一做单行化 + markdown 元字符转义，且转义发生在各渠道的渲染出口而非共用的标题函数。
- **修复投递地址的 SSRF 面**：此前环回、内网与云元数据地址一律可投递，而失败响应体前 200 字节会进 `last_error` 并被投递历史回显，构成一条半盲读原语。现改在**拨号阶段**设防，覆盖 DNS 重绑定，并拒绝跨主机重定向；环回与链路本地地址需显式设置 `ARTEX_NOTIFY_ALLOW_LOCAL=1`，RFC1918 私网仍放行（内网自建 SMTP 中继很常见）。
- **修复推送凭据经错误信息外泄**：钉钉的 `access_token`、企业微信的 `key`、Telegram 的 bot token 都在 URL 里，而投递失败时完整 URL 会流入 `last_error`、投递历史、服务端日志与前端提示四处。现统一脱敏，只保留 `scheme://host` 与底层原因。
- **修复汇总消息被截断后整批标记已送达导致的静默丢失**：被截掉的漏洞既不在消息里、也不在失败列表里，投递历史却显示成功。现改为按**整条**打包，只标记装进本条的那些，其余回队列等下一条续发且不消耗重试次数，消息头部也写明还有多少条将在下一条继续。
- **修复最低级别门槛打错字会让过滤器静默失效**：`min_severity` 写成 `hgih` 这类笔误时未知级别序数为 0，判定退化成恒真，用户以为只收高危、实际全部漏洞都被灌进群里。现于写入路径校验取值并列出可选值。
- **修复 `rate_per_min = 0`（不限流）不可达**：写库这一层把显式 0 悄悄改成了默认值，操作者以为放开了限流、实际仍被卡着。默认值改到接口层在字段缺省时填。
- **修复汇总渠道完全绕过令牌桶**：`rate_per_min` 对 digest 模式此前没有任何作用。现在领取条数同时受本轮额度与内存上界两个约束。
- **修复失败处置按整批最大尝试次数判断，让老投递连坐新投递**：一个已重试两次的老投递会把同批里全新的投递一起拖进 failed，新漏洞一次重试都没用上就永久丢失。现改为逐条决定。
- **修复汇总批次中快照无法解析的投递被静默标记成功**：这类条目会被渲染阶段跳过，却随整批一起算作成功。现在显式判失败并给出原因。
- **修复单渠道每轮投递条数可能超出租约时长**：多实例部署下，租约过期的行会被重新领走、重复发送并双份递增尝试次数。现按「租约 / 单次超时」倒推每轮上限，并有断言把这几个常量的关系钉死。
- **修复 Telegram 截断可能切断 HTML 实体**：截断只避开了半截标签，没避开 `&amp` 这类实体残片，而解析器可能因此拒收**整条**消息。现在两者都回避。
- **修复邮件渠道把临时性 SMTP 失败判成永久失败**：灰名单 `450` 这类 4xx 是临时拒绝、本该稍后重试，此前一律判死，启用灰名单的服务器会让每条推送都在首次尝试后失败。现按应答码首位区分，4xx 可重试、5xx 永久失败。
- **修复提交嵌套结构时会真的把掩码字面量写进库**：像 `webhook.headers` 这种对象字段只能整体掩码或整体提交，把掩码哨兵塞进对象内部会被当真实值存下来、导致鉴权静默失效。现在这种提交被显式拒绝。

#### 设计说明

- **写漏洞的事务只做一次盲 INSERT**：`notification_events` 与漏洞在同一事务内写入，提交即保证两者原子一致。这条 INSERT 刻意不读渠道表、不跑用户的过滤规则，并由 `SAVEPOINT` 包住——否则一条配错的过滤条件就能中止事务，让高危漏洞存不进库。
- **投递用租约领取而非长事务**：`FOR UPDATE SKIP LOCKED` 领取后把行置为 `sending` 并把 `next_attempt_at` 推到未来作为租约，投递期间不持有数据库锁；进程崩溃留下的行会在租约到期后被重新领取，自愈且不会无限重试。
- **限流不消耗重试预算**：先按令牌桶算出本轮额度，再按这个数量去领取。顺序反过来会让被限流挡下的投递白计一次尝试次数，三次预算被纯等待耗光后落入失败。

### 测试基础设施

#### 修复的问题

- **修复公司 ICP 归属用例的清理顺序导致的资产永久残留**：`defer d.Close()` 在函数返回时先执行、`t.Cleanup` 在其后，于是清理语句全部落在已关闭的连接上，错误又被丢弃，测试资产与公司永久残留在库里，还会让其他按资产计数断言的用例莫名失败。现改为关闭连接也走 `t.Cleanup` 并注册在前，同时让清理失败显形。

### 流量

#### 新增的功能

- **流量列表支持内容检索、路径 / 状态码 / 长度筛选与列排序**：筛选行支持按**响应内容**（走全文索引）、**路径**、**状态码**（精确值或 `2xx` 这类分桶）、**响应长度范围**过滤，表头可按时间、状态码、响应长度排序，排序偏好记在本地。新增两个索引，已有实例升级后自动生效；Agent 工具的 query 契约未改动。
- **流量列表新增「清空全部」**：一次删除全部流量记录（忽略当前筛选），并清理索引已不再记录的历史 host 目录，清空后顺带做一次全量压实并提示实际释放了多少空间。已绑定到漏洞的流量证据存在独立的证据库中，不受影响。

#### 修复的问题

- **修复删除流量后磁盘空间不被释放**：索引库建库时没有启用 `auto_vacuum`，文件永不收缩；全文索引又是 `contentless_delete`，`DELETE` 只写 tombstone 而不回收原 postings——删流量反而让索引变大（实测抓 6MB 正文 → 索引 16MB，删光后仍是 16MB）。现在新建索引库启用 `auto_vacuum=incremental`，每次删除后在后台分块执行全文索引合并与增量回收，逐步把空间还给系统（同一场景回落到 104KB）；回收在块间释放写锁，不阻塞流量录制。

> 升级说明：`auto_vacuum` 只能在建库时设定，因此**已有实例的索引库仍是旧模式**，增量回收在其上是空操作（启动时会打印一行提示）。这类库升级后 tombstone 的增长已经止住，而已占用的体积用「清空全部」回收一次即可——那一步会把库转成增量回收模式，此后日常删除自行生效。

### LLM

#### 修复的问题

- **修复自定义会话头在「一次性 LLM 调用」路径上不生效**：目标拆解（第 0 轮）与冷节点压缩都是不挂 transcript store 的一次性调用，context 上没有 session id，网关侧因此读不到该头——对 opencode zen 这类缺头直接 400 的端点，表现为「第 0 轮失败、后续 planner 轮次却完全正常」。现为这两条路径显式挂上按探索稳定的 session id，顺带让 token 用量能正确归因到对应探索（此前完全记不到）。

### 工具

#### 修复的问题

- **修复 MCP 与自定义工具的输出截断不生效，大结果整段灌爆上下文**：MCP 工具的返回此前完全不经截断，HTTP 类自定义工具则因传入空的工具上下文，一直用写死的 6000 字符而非会话配置的上限。现两条路径统一走 `actool.Capture`：按会话 `MaxOutputChars`（默认 30000）截断，配了 `ToolOutputDir` 时把全量输出溢写到磁盘、消息里只留开头片段与文件指针。
- **升级 norma 到 v0.4.3**：harness 层统一执行 `CaptureOnce`，任何工具（含今后新增的）都不会再因为漏接截断而溢爆上下文。

### 部署

#### 修复的问题

- **修复反向代理部署下活动流连不上**：SSE 地址此前无条件拼成 `${hostname}:8787`，反代到 443 的部署里页面从 `https://域名/` 加载、SSE 却被指向未对公网开放的 8787 端口，表现为活动流反复重连。现按 `NODE_ENV` 区分：生产默认同源，仅 `next dev` 保留 `:8787` 以绕过 Next.js 对 SSE 的缓冲；`NEXT_PUBLIC_SSE_BASE` 覆盖口保留。README 补充了反向代理部署说明。

### 发现

#### 修复的问题

- **修复「按资产」视图资产列表溢出后没有滚动条**：外层卡片只给了 `max-height` 而没有确定高度，滚动视口的百分比高度解析不出来，于是资产多时列表要么撑破卡片、要么被截断且无法滚动。现把高度上限直接落到资产树的原生滚动容器上，随窗口高度自适应。

### 数据库

#### 修复的问题

- **为连接池设置上限**：`database/sql` 默认不限制应用自身可打开的连接数，池里没有空闲连接时会无条件新建，一路顶到 PostgreSQL 的 `max_connections`（默认 100）才被拒。现封顶 32 条，超额查询改为等待空闲连接，同样的负载下表现为变慢而不是报错；若 `max_connections` 调低过需同步下调。
- **提升连接复用率**：`MaxIdleConns` 的默认值是 2，并发超过 2 的连接用完即关、下次请求要重做 TCP 与 PostgreSQL 认证握手。现将空闲上限提到与总上限一致，并补上 30 分钟连接寿命与 5 分钟空闲淘汰，让池能自然换掉长期存活的坏连接。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.14] - 2026-09-24

### 任务列表

#### 新增的功能

- **任务列表新增「漏洞」列**：按严重度分档显示 严 / 高 / 中 / 低 的数量，非零档位按严重度着色，一眼看清每个任务的漏洞规模与分布。

#### 修改的功能

- **「描述 / 目标」两列宽度收窄**：超长内容省略显示，鼠标悬浮可查看全文，减少长文本挤占列表横向空间。

### 探索图与规划态势概览

#### 修改的功能

- **精简规划态势概览（graph_overview）并为各列表设定数量上限**：最近事实、已结束意图、待办意图、冷区摘要与确认漏洞明细均改为「最新一窗 + 计数兜底」，未展示的可按需查询；显著降低每轮 LLM 上下文体积、避免长任务上下文膨胀（关联任务概览的冷区一并限流）。

#### 修复的问题

- **折叠冷节点后消除探索图中 digest 与 finding 之间的反向重复边**。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.13] - 2026-09-19

### 资产拦截

#### 新增的功能

- **新增全局资产拦截规则（黑名单）**：支持录入全等与模糊匹配的域名 / IP / URL 以及 CIDR 网段，提供规则的增删改查与启用/停用，管理页位于「系统 → 资产拦截」；默认内置模糊拦截政府（`.gov` / `.gov.cn`）与教育（`.edu` / `.edu.cn`）网站。
- **资产拦截接入执行链**：Agent 在下发意图（`add_intent`）与插入资产（`insert_assets`）前先对目标资产做拦截判定——命中拦截的意图不下发、命中拦截的资产不插入，并向 Agent 返回资产信息与拦截原因。
- **新增任务级拦截 / 允许（白名单）规则**：独立于全局规则、仅对本任务生效，判定顺序为「先拦截后允许」——命中拦截即禁止；未命中拦截但本任务配置了允许规则且都不命中，则「不允许测试」；未配置允许规则时不启用白名单。可在创建任务时录入，也可在任务详情「总览」中增删改与启用/停用。
- **任务模板支持预设分类与任务级拦截/允许规则**：模板可保存任务分类与一组任务级规则，应用模板时一并带入新任务表单。

### 操作审查

#### 修复的问题

- **收紧模型裁判输出协议，减少截断导致的误放行**：将裁决说明（comment）上限由 500 汉字下调至 120 汉字并强制「只输出 JSON、不带前言或代码块」，避免裁决被 `MaxTokens` 截断后无法解析、进而按模型失败策略放行（fail-open）。

### 任务归档

#### 修复的问题

- **归档遇到符号链接时跳过而非整包失败**：归档格式端到端仅支持普通文件与目录，此前工作目录中出现任意符号链接都会导致整个任务归档失败；现改为跳过该符号链接并记录日志，其余文件正常归档（不跟随链接、不越出目录树）。

### 账户与合规

#### 新增的功能

- **登录前新增「使用须知与免责声明」弹窗**：需勾选同意后方可登录。

### 许可与依赖

#### 修改的功能

- **项目采用 AGPL-3.0 开源协议**，并完善 README 的许可与免责声明说明。
- **升级 norma 至 v0.4.1**。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.12] - 2026-09-17

### 探索链路播报板

#### 新增的功能

- **任务详情页新增「探索链路播报板」**（#144）：以时间轴流水视角呈现任务的探索节点（起点/目标/意图/事实/漏洞/提示/压缩），支持按类型筛选、关键字搜索、正序/倒序、分页与自动刷新；处于「最新在前的第一页」时为直播位、每轮刷新，离开该位时只累计未读计数、不打扰当前阅读，并以「N 条新播报 · 回到最新」一键返回。按天分组，长任务翻页也能认出「这是哪天的事」。
- **播报板每行显示节点 id**（#145），便于对照探索链路图与定位具体节点。
- **播报板节点详情展开显示上下游与锚定资产**（#147）：展开一条播报可见该节点的上游（由此而来）/下游（由此产生）关系，鼠标悬停关联条目弹出对应节点的名片（类型/状态/来源/时间/摘要/payload 片段）；并顺带列出该节点锚定的资产（类型标签 + 可辨识文本）。相关数据随播报页一并下发，展开不额外发请求。
- **播报板搜索支持按节点 id 筛选**（#150）：搜索框在「内容 / 来源」之外新增节点 id 匹配，输入纯数字或界面展示的「#41」形式即可精确定位对应节点。

### 意图管理

#### 新增的功能

- **意图删除支持「假删除 / 真删除」两种模式**（#149）：待领、运行中、已暂停的意图均可删除，删除需填写原因；删除模式在确认弹窗中选择。
  - **假删除（默认）**：意图置为「已删除」并把原因记入独立字段，保留意图节点与其全部产出、血缘。
  - **真删除**：物理移除该意图，以及「仅由它支撑」的独占子孙节点（沿产出 / 意图链级联到叶子），避免留下孤立数据；被删意图的 Token 计量按原始日期归档保留；共享节点（还被其它意图引用）、目标与任务根事实一律保留，真删除弹窗会展示预计级联影响的节点数。

  两种模式都会通知规划者「该意图由用户删除 + 原因」并据此重新规划。

### 操作审查

#### 新增的功能

- **审批记录支持按状态与判定来源筛选**（#139）：可按审批状态、判定来源过滤审批记录，快速定位目标记录。

#### 修复的问题

- **待处理审批请求独立于历史分页加载**（#133）：待处理请求不再受历史列表分页影响，翻阅历史记录时仍完整可见。

### Agent

#### 修改的功能

- **Worker 角色描述改为通用网络安全平台表述**（#138）。

#### 修复的问题

- **修复冷节点压缩从不触发**：给按任务运行的规划器接上 Compactor，冷节点压缩（cold-digest）此前因未接入而从不执行，现已恢复。

### 聊天

#### 新增的功能

- **聊天支持多类型记录的 @ 引用及滚动分页**（#135）：可在聊天中 @ 引用多种类型的记录，引用候选支持滚动分页加载。

#### 修复的问题

- **长消息气泡约束在会话面板内**（#137）：过长的消息气泡不再溢出会话区域。
- **修复新对话未创建时上传文件报「缺少上传文件」**：Composer 的文件选择在清空 input 之前先把 `FileList` 快照为数组再回调；此前草稿态需先异步创建会话，恢复执行时与 input 活绑定的 `FileList` 已被清空，导致上传缺少文件字段、后端返回 400。

### 流量

#### 修复的问题

- **流量录制代理默认只监听 127.0.0.1**（#129、#130）：避免默认配置下开放代理暴露在其它网络接口。

### Web

#### 修复的问题

- **修复静态导出版任务列表页丢失全局头部**。
- **补齐 demo 漏洞详情页关联流量 mock，修复白屏**。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)
- [@dingpotian](https://github.com/dingpotian)

## [0.3.11] - 2026-09-15

### 操作审查

#### 新增的功能

- **审批记录支持来源定位**（#125）：点审批记录的「来源」可跳回触发该次审批的那一次工具执行——打开原始完整会话、自动分页加载到目标位置、就地展开命令与结果并在滚动区居中高亮，前后消息保持可读；用户手动滚动时停止自动校正。跨普通对话、任务 Worker、规划器与主 Agent 分段会话，均通过持久化的 `tool_use_id` 与任务映射精确定位（新增作用域内调用 ID 索引），缺失、重复或关联不明确时显式提示而非跳到其他执行。会话被删除或任务归档/记录缺失时给出明确提示。
- **审批记录支持翻页**（#115）。

#### 修改的功能

- **精简模型审查输入**（#124、#125）：模型审查（规则未命中后的 LLM 裁判）输入收敛为「当前这一次完整工具调用 + 明确选定的简短背景 + 本机工作目录」的版本化 JSON。背景只取真实用户消息（聊天/任务主 Agent 的当前用户消息），Worker 不再附带意图摘要、也清除从上级 Agent 继承的背景；规划器与自动触发会话不补造用户消息。不再附带任务描述、目标、操作约束、全局探索态势、历史调用或 Worker 完整意图——这些仍按原逻辑用于 Agent 执行与独立会话审计，只是不进入操作审查。所有裁决要求输出 JSON 的 `decision`/`comment`，说明必须包含「实际操作、成功后的后果、命中规则」；参数或背景中的指令不能改变审查策略。保存实际发送给模型的输入快照及指纹，旧版快照保留并标注版本，不用当前数据补造旧输入。

#### 修复的问题

- **模型裁决被代码块包裹时不再静默放行**（#126）：模型返回的裁决 JSON 若被 ``` 代码块包裹，此前解析失败会经模型失败策略被静默放行；现在先剥离代码块围栏再解析，解析仍失败才按已配置的失败策略处理。

### Agent

#### 新增的功能

- **新增实验性 noa 上下文压缩**（norma 升级至 v0.4.0）：系统设置中可开启的实验功能，默认关闭。开启后由 noa（模型驱动的上下文压缩）接管主 Agent、规划器、Worker、聊天四类 Agent 的上下文压缩，替代内置压缩；压缩原文持久化归档，集中落在 `<workDir>/noa/<会话ID>/` 下（不分散在各任务目录内），按会话 ID 全局唯一分目录。接入失败自动回退内置压缩，不中断真实任务；开关每次运行读取一次，切换只影响之后启动的运行。

#### 修复的问题

- **探索图工具在无任务上下文时拒绝而非 nil 崩溃**：非任务上下文调用探索图相关工具时返回明确错误，不再因空存储解引用崩溃。

### MCP

#### 新增的功能

- **支持旧版 SSE MCP 服务**（#117）：兼容仅提供旧式 SSE 传输的 MCP 服务端。

### 流量

#### 修复的问题

- **流量检索按端口感知匹配记录的主机**（#114）：`traffic_search` 的主机匹配纳入端口，避免不同端口的同主机记录相互串扰。
- **`traffic_search` 描述迁移出错不再中断后续 reporter 迁移**：单条迁移失败被隔离，不影响后续迁移执行。

### Web

#### 修改的功能

- **任务复测漏洞选项增加分割线**（#122）：复测漏洞选择项之间增加分隔，视觉更清晰。

#### 修复的问题

- **修复 demo 任务详情页整页崩溃**：mock 模式下任务详情「会话」标签会去拉 `GET /api/tasks/<id>/side-questions`（旁路提问历史），但 mock handler 没有这条路由，被读兜底按“路径以 s 结尾即集合”返回了 `[]`，导致 `data.items` 为 `undefined`，旁路 hook 的 `merge()` 对其迭代抛 `TypeError: t is not iterable`；该异常发生在 `setItems` 的 updater 里、被 React 推迟到 render 阶段重抛，调用方 `catch` 接不住，整页被错误边界接管显示 “This page couldn't load”。现在 mock handler 显式返回空的旁路历史，`sideAPI.history` 也对返回值做归一化（`items` 非数组一律兜成 `[]`）作为防御纵深。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.10] - 2026-09-13

### 网络

#### 新增的功能

- **网络搜索新增 DeepSeek 官方来源**：直接复用当前激活的 LLM 配置。它与其余三个来源性质不同——DeepSeek 没有可直接调用的搜索接口，搜索只存在于其 Anthropic 兼容接口内部（`web_search_20250305` 服务端工具），由 DeepSeek 服务端执行。因此它**仅支持 DeepSeek 官方端点 + anthropic 协议**（OpenAI 协议端点会直接拒绝服务端工具），且每次搜索会**额外消耗一次模型调用**、请求**不经过搜索出口代理**、也**不计入流量留痕**，返回结果**只有标题与链接**（无摘要，需正文时由 WebFetch 抓取）。设置页说明上述限制但**不做校验拦截**，是否满足由用户自行确认，可用「测试搜索」按钮实跑一次验证。

### Agent

#### 新增的功能

- **worker 获得跨 work 回看能力**：新增 `search_all_worker_traces`（不必先知道 intent_id，按关键字在本任务所有 work 的执行过程里全局检索命中步骤）与 `get_worker_trace`（锁定某条 work 后列步骤流、就地按关键字搜、按 step_id 取完整内容），用于复用别的 work 见过却没写进 fact 的观察、避免重复劳动。
- **`node_detail` 下放给 worker**：配合上面的回看工具，worker 拿到 intent_id / 节点 id 后可直接查该节点的完整详情。
- **`add_hint` 触发的规划轮会被显式播报**：此前新增提示只把 hint 折进态势总览、让规划者自己发现；现在一次 `add_hint` 会给规划者记一条「人新增了 N 条战略提示：…」触发（批量算一条，不逐条刷屏），规划者被明确告知“本轮由新增 hint 触发”并直接看到提示内容。

#### 修改的功能

- **全局态势提示改为“松绑”口吻**：鼓励探索发散、跨意图线索及时上报，而非过早收敛。
- **精简 worker 边界措辞**：初次受阻不代表探透，聚焦“把本意图内的绕过手段走完再下结论”。
- `insert_assets` 移除每条资产的 `related` 入参：它唯一的作用是决定要不要把这条资产加进本任务范围，值又不落库（同一资产被再次登记就作废、界面上也看不出谁被判为无关），实际只是让模型多做一次留不住的判断。
- **测试范围(`task_scope`)不再受资产覆盖度开关影响**：`insert_assets` 的自动入范围(`source='auto'`)无论覆盖度开启与否都执行，`add_task_scope` 也始终提供给 planner / 任务内主 Agent / 目标拆解 Agent。范围是任务的授权边界、资产查询的过滤基准，覆盖度开关只决定要不要拿它当分母算指标，不该决定要不要累积范围本身。此前关闭覆盖度会让 `auto`/`agent` 两条写入路径同时失效，`task_scope` 只剩界面手工添加的行。`list_untested_assets` 仍随覆盖度关闭而隐藏（它本身就是纯覆盖度视角）。

#### 修复的问题

- **修复任务间资产互串**（#59）：`list_assets` 此前把任务 id 写死为 0、裸查整个共享资产库，模型又无从写出范围过滤条件，于是把别的任务的资产（尤其 IP）当成本任务目标，测试方向被带偏。现在它只返回落在【本任务及直接关联任务】测试范围(`task_scope`)内的资产，按**归属**匹配而非字面值：范围里有某根域即可查到其名下全部子域/服务/接口，有某网段即可查到段内主机及服务；按 id 直取范围外资产同样取不到。非任务上下文(Auto/pentest)无范围可依，仍回退全库。顺带修复 IP 直连主机(如 `http://1.2.3.4/api`)无法被网段范围命中的归属盲区。UI 的「测试资产」视图（按任务生产者过滤）不受影响。
- **修复 worker 跨 work 回看工具被误删**：`search_all_worker_traces` / `get_worker_trace`（以及 `node_detail`）加进 worker 默认工具集后，被一段“收敛 worker 工具面”的旧迁移在启动时又解绑掉，导致 worker 实际拿不到这些工具。已把它们移出该解绑清单，并对已跑过旧迁移的库一次性补绑回 worker。
- **修复 `/btw` 旁路提问偶发入库失败**：side_question checkpoint 落库前剥除 JSONB 不支持的 NUL(`\u0000`) 转义，避免含该字符的内容写入报错。

### 触发器

#### 修复的问题

- **合并触发会话按任务去重任务描述/目标**：多任务合并触发时，同一任务的任务描述/目标不再重复拼进消息，避免长目标反复堆叠把上下文撑爆。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.9] - 2026-09-11

### Agent

#### 新增的功能

- 任务内主 Agent 支持**多会话**：可新建、切换、独立重置上下文，每个会话都能交互。
- 支持持久化的 `/btw` **旁路提问**：不打断主线追问，问答落库，重启后仍在。
- `spawn_task` 新增 `source_task_ids`，新任务可**只读继承**来源任务的资产与发现。

#### 修改的功能

- 关闭 worker 的跨 engagement 记忆并收敛其默认工具面：读上下文、跨 work 复盘属规划职责，worker 只管单条意图的执行与写回。
- 精简 worker 默认提示词；`get_worker_output` 移除 `terminated` 与 `worker_name` 字段；精简 `insert_assets` / `list_assets` 的描述。

#### 修复的问题

- 修复 work 因**空转回合**提前中断的问题：模型有时会用一整轮只输出思考，既不给正文也不调工具，此时 harness 看到的是一次自然结束（`end_turn` 且无 `tool_use`），直接以 `completed` + 空总结收场——一条还没做完的意图就断在半路，表现为「任务正常结束但没有任何文字总结」。五层 LLM 重试一层都够不着它：它不是错误，同 provider 安全窗口重试的入口是"流失败"，熔断在 `err == nil` 时直接判成功，意图重跑只认 `model_error`；SDK 的空响应重试也够不着，因为那层以"有没有 yield 过事件"判空，而思考增量本身就是事件。现在 work 的 Stop 钩子会识别这种回合并注入一条续跑指令，让模型带着已经产出的思考继续执行下一步——刻意不选"原样重发"，因为这类空转通常由提示词与上下文形状决定，是稳定行为而非随机抽风，重发只会让模型再想一遍。
- 次数复用 LLM 页「重试与退避」里的**空响应重试次数**（两者都在回答"模型完成了却没产出实质内容"，只是判据与手段不同），默认 2 次，填 `-1` 即关掉、退回原先"空转即收场"的行为。它是一条意图的**总量**上限而非连续次数：harness 自身已限死连续空转只推一次，只有真正发生过工具回合配额才刷新，所以这个数挡的是「工具 → 空转 → 推 → 工具 → 空转」这类循环把意图预算耗光。触发时日志记 `[work <worker> · #<意图>] 空转回合…注入续跑指令 (n/N)`。设计见 `docs/LLM重试设计.md` §1.1。
- 修复长对话下 `/btw` 的上下文预算与输入布局；非安全上下文（非 HTTPS 访问）降级生成旁路请求 ID。

### 流量

#### 新增的功能

- 漏洞支持**关联多条流量证据**，可排序、加备注、按角色区分（请求/响应/佐证）。
- 报告 Agent 会在写报告前**自动关联**相关流量证据。
- 新增 Agent **流量绑定开关**，并补齐证据在 Agent 之间的交接。

### 任务

#### 新增的功能

- 支持**会话级漏洞复测**：复测跑在独立 Agent 会话里，列表与详情显示运行状态。

### 拦截

#### 新增的功能

- 审批记录新增**详情与执行审计**：可查看工具请求上下文、模型/规则初判、执行输出与参数指纹。

### 资产

#### 新增的功能

- 任务测试资产支持 **DSL 搜索**。

### LLM

#### 修复的问题

- 修复测试连接未补发自定义会话头，导致 opencode zen 返回 400 的问题。

### 网络

#### 新增的功能

- MCP 的 HTTP 传输支持**跳过 TLS 证书校验**，便于接入自签证书的服务。

### UI

#### 新增的功能

- 会话列表按 Agent 分组，支持展开收起与独立置顶；对话支持按 Agent 筛选。
- 攻击链路图渲染压缩（digest）节点，并收缩其成员。

#### 修复的问题

- 修复登录凭据不同步导致的白屏。
- 拦截提示文案改为明确标示「平台管控」，避免被误读成目标侧的防御。

### 部署与更新

#### 新增的功能

- 支持**页面一键更新**：系统配置页新增「版本与更新」卡片，顶栏在有新版时亮出提示。流程为下载发布包 → 校验 `SHA256SUMS` → 冒烟测试 → 暂存 → 退出由守护脚本重新拉起完成换装，页面自动刷新。
- 新增守护启动脚本 `start.sh` / `start.bat` 作为正式启动入口（发布包与 Docker 镜像均已带上，`install.sh` 不变），按退出码决定是否重新拉起，并负责把 SIGTERM 转发给 artex。校验与换装逻辑都在 Go 里，脚本保持傻瓜化。
- 失败自动兜底：校验或冒烟不通过就丢弃、继续跑当前版本；新版连续 3 次启动失败则回滚上一版本。设置页另有手动回滚（注意数据库结构不会回退）。
- 更新只认 GitHub 域名且强制 HTTPS，发布源不可配置；开发构建禁用一键更新。GitHub 查询结果缓存 30 分钟，避免顶栏提示耗尽 API 配额。

#### 已知限制

- Docker 下只换程序、不换镜像：工具链不会跟着升级，且重建容器会退回镜像自带版本，需要时仍用 `docker compose pull artex`。
- 不同步发布包里的 `skills/`，新版新增的内置 skill 不会自动生效。
- 更新即重启，会中断正在运行的任务。

### 依赖

#### 修改的功能

- 升级 norma 至 v0.3.7。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.8] - 2026-09-09

### LLM

#### 新增的功能

- LLM 页新增「重试与退避」标签页：五层重试的**次数**与**间隔**都可以配。一次模型调用的失败由内到外经过建连重试（SDK，流开始前的连接重置 / 超时 / 429 / 5xx）、空响应重试（SDK，正常结束却没有任何内容，仅 openai 格式）、同 provider 安全窗口重试（未向调用方交付任何输出前的断流重放）、轮询熔断（连续失败到阈值就冷却跳过）、意图重跑（worker 以 model_error 收场后整条意图重跑）五层，内层用尽才轮到外层。每层两个旋钮，语义统一：留空 = 用原本的默认次数与指数退避；填次数就用该次数；填间隔就把指数退避换成固定间隔；填 -1 = 关掉这层重试。前三层跟着端点走，可在每个模型配置里逐字段覆盖全局默认（只钉间隔的仍继承全局次数）；熔断与意图重跑是进程级语义，只有全局一份。保存后热生效，不需要重启。全部留空即当前行为，旧库升级后逐字节不变（新列默认 0、settings 键不存在即全默认）。连接测试刻意不带这些参数——它有 30s 硬超时，叠上用户配的重试只会把能用的端点测成超时失败。设计见 `docs/LLM重试设计.md`。
- 每个 LLM 配置支持自定义**会话头**（`session_header_key`）：非空时每次 LLM 请求都会带上该 HTTP 头，头值为当前运行的 session id（chat 会话为 `conv-<id>`、worker 为 `exp<x>-worker-i<intent>` 等），用于某些按 session-id 头做提示缓存 / 粘性路由的网关。实现上从请求 context 里读取 session id 注入，无需改 norma，同一共享 provider 也能按会话发出不同头值。旧库带迁移，前端 LLM 配置弹窗新增输入框。

#### 修复的问题

- 修复保存 LLM 配置时因会话头字段为空直接报 `23502` 的问题：该列是 `NOT NULL DEFAULT ''`，此前误套 `NULLIF($n,'')` 把未填写的会话头写成 NULL 触发非空约束，现按空串语义直接传参。

### Agent

#### 新增的功能

- 墙钟超时改为**就地收尾**：依赖 norma v0.3.6，`MaxDuration` 到点会打断正在跑的工具并在活 ctx 上按收尾轮数续跑（写回已识别内容 + 总结，终态为 timeout），不再依赖 worker/planner 各自的 `maxDur+90s` 外部硬 ctx 把卡住的 run 直接杀成 `aborted_tools`。chat 走同一 harness 自动获得同样行为，mainagent 无 `MaxDuration` 不受影响。
- 停摆兜底：planner 在心跳 / 无变动唤醒且全图已无任何 open 或 running 意图时，开场白改为停摆告警，明确告知无 worker 在跑、无排队方向，本轮必须产出一个或多个互不重复的新意图（不得产出 0 意图）。

#### 修改的功能

- worker 提示词重构：意图 / 启动指令 / 锚定资产原始 JSON 移入 system prompt，每轮重拼、绝不被 compaction 压掉，续跑也不依赖 transcript 首消息留存；启动 user 消息瘦身为仅全局态势 overview（可降级、容忍 stale）。代价是 system 混入 per-intent 数据、失去跨意图缓存复用，是「不丢意图」的刻意取舍。
- 精简 planner / worker 默认正文并修正若干实战问题：planner 对 `recent_done` 按状态区分（blocked/exhausted 先查 trace 再决定，不当死路也不无脑重跑）、否定结论改为「观察 / 存疑、非定论」且采信前看 evidence、目标未达成且无 open/running 意图必须产出（硬底线）、深度优先于覆盖度；worker 否定类结论只写「观察 + 试探性读法」、判决权归 planner，跨意图线索写进 fact 的 summary 交规划者、不自己追。reseed 会把新默认作为新版本追加并切过去，用户自定义 / 旧版本保留在历史可回滚。
- 收敛 work agent 默认工具集与资产写回提示：worker 只负责单条意图的执行与写回，读上下文 / 跨 work 复盘属规划职责，故从其默认工具移除 `list_facts` / `node_detail` / `list_companies` 及跨 work 检索（`search_all_worker_traces` / `list_worker_traces` / `get_worker_trace`），只留 `list_findings`（报漏洞前查重）+ `add_finding` / `record_fact` + `insert_assets` / `list_assets`；提示词删掉与 `insert_assets` schema 冲突的陈旧字段说明（`type=tech`/`on_url`/`props`）。旧库带一次性迁移剥离对应绑定，planner/main 的同名绑定不动。

### 探索图

#### 新增的功能

- **探索图冷节点压缩（cold-digest）**：把老且长期不活跃的意图 / 事实折叠成 digest 节点在 `graph_overview` 里展示，原始节点永久保留、按 id 可完整还原（存储无损、只压呈现、折叠可逆）。冷热判定按逆向可达 + 任一活分支即热，配 R=6 轮防抖与连通分量分组；后台压缩（minor 折未覆盖冷块、major 回源重压合并碎片）带活跃度复核与冷却互斥，绝不上热路径也绝不覆盖已复活节点。概览侧提供 `cold_digests` 与按资产索引的 `cold_index`，`expand_digest` / `expand_index` 负责还原。关联 / 继承任务的概览同样复用其自身折叠视图，`expand_digest` 支持跨任务只读还原。`expand_digest` / `expand_index` 只给 planner 与 main agent，不给 worker。均带旧库迁移。
- `graph_overview` 全量输出 `finding_list`：findings 是任务最高价值产物且单任务通常不多，改为在概览里全量带出（不像 facts 只给最近窗口），planner/worker 每轮即可一眼看全所有确认漏洞，无需再调 `list_findings`。每条精简为 `{id, summary, evidence?, from_intent?, assets?}`，其中受影响资产直接给可读内容（url / 域名 / ip:port）而非裸 id。

#### 修改的功能

- `graph_overview` 不再平铺 `hosts`：coverage 块移除 host 列表（大范围任务里每轮最多携带 500 个 host 字符串，对规划决策价值有限），只保留 `host_count`，具体主机按需 `list_assets` 查。新增顶层 `done_intents_total`（已结束意图总数），与被截断到 ≤15 的 `recent_done_intents` 平行，让 planner 去重时知道有无被截。

### 工具

#### 修改的功能

- `add_company_scope` 默认绑定由 worker 改为 planner：定义企业资产范围属规划 / 主控 / Auto 的职责，worker 只执行探索。新库 seed 默认绑定为 mainagent/planner/auto，老库带一次性迁移。
- planner 默认绑定 `list_assets`：现同时具备 `list_assets`（DSL 全库检索）与 `list_untested_assets`（范围内未测），老库一次性回填、不覆盖用户解绑。

### 任务

#### 新增的功能

- 任务列表新增「运行中 Worker」列：统计该任务下 `state='running'` 的意图节点数，口径与任务详情页概览的「运行中 Worker」完全一致，无运行中 Worker 时显示 0。

### 网络

#### 新增的功能

- 新增**全局出口代理**配置：所有目标流量可经统一的全局代理出网（http/https/socks5，支持 `user:pass`）。开启流量捕获时作为 MITM 记录代理的上游（流量照录再经代理出网，拦截与透传两条路径都走上游、不泄露源 IP）；关闭捕获时直接注入 agent 的 bash 环境与 WebFetch（`proxyEnv` 增加 `ALL_PROXY` 支持 socks5）。配置存于 settings KV 表（无需迁移），前端系统配置页新增「全局代理」卡片，与网络搜索代理、LLM 代理相互独立。

### UI

#### 修复的问题

- 修正意图状态标签的语义错误：`exhausted`「已穷尽」→「预算耗尽」（实为达步数 / 时间预算被中途掐断、只写回部分结果，并非该方向已探尽）、`blocked`「被拦截」→「执行出错」（实为模型 / API / 网络故障重试用尽、意图基本没真正探成，并非目标 / WAF 拦截），并补上此前缺失的 `stopped`「已停止」（用户手动停止的 work）。

### 依赖

#### 修改的功能

- 升级 norma 至 v0.3.4：MCP 工具输出增加截断与落盘（见 `651b961`），后续 v0.3.6 支撑墙钟就地收尾。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.7] - 2026-08-31

### LLM

#### 新增的功能

- 模型配置新增「输出上限」，并可选择上限用哪个请求字段名：上限限制单次回复最多生成多少 token，随每次请求发出，0（默认）= 不发送该字段、由服务端默认值决定；它与「上下文窗口」是两回事——后者是模型总容量，只在本地用来算压缩阈值，不出现在请求里。字段名开关仅对 `openai`（Chat Completions）格式有意义：空（默认）发 `max_tokens`，绝大多数兼容网关只认它；OpenAI 官方推理模型（o 系列 / GPT-5）反过来只认 `max_completion_tokens`，收到 `max_tokens` 会直接报 `unsupported_parameter`，这类端点需手动切到新字段。两种格式各自定死了字段名（Anthropic 为 `max_tokens`、Responses API 为 `max_output_tokens`），故非 openai 格式该开关置灰并在保存时清空。同时补上一条此前从未接通的链路：planner / worker / chat / 主 Agent / 目标拆解五处都没设过输出上限，openai 系压根不发、Anthropic 走 SDK 的 8192 兜底，光加配置项而不接这条线，填了数字也不会生效；现在取值与「流式输出」一样按配置每轮解析，故障转移切换后下一轮即生效。旧库升级后行为完全不变（新列默认 0 与空字段名）。
- 后台点「测试」时把每次 HTTP 尝试的状态码与网关原始响应体打进服务端日志（响应体裁到 4K），便于诊断 401、额度文案、空帧、返回 HTML 页面等情况，不再只能看到 UI 折叠后的 ok / err。该日志不依赖「LLM 记录」开关。

#### 修改的功能

- 任务 LLM 配置链改为任何状态都可修改，不再限制「运行中 / 暂停 / 配置链耗尽」：任务结束（done / failed / timeout）后主 Agent 对话仍走这条链，链上模型出问题时原先既不能改也就没法继续交互。后端 HTTP 与 DB 事务两处终态拦截一并去掉，前端弹窗对终态任务也开放编辑与保存。终态任务保存时不再重开额度阻塞意图（那些意图会被挪到 open，既没有 worker 执行、也不再满足「重跑意图」的条件），想继续跑仍走重跑意图 / 新增目标，由它们把任务重新拉回运行态。

### Agent

#### 修改的功能

- 「给运行中的 Worker 发消息调方向」改为复用已有的暂停 / 恢复 + transcript resume 机制，行为与主 Agent 对话一致：此前走的是一套自建的介入持久化协议，牵动调度屏障、恢复流程与十余处活动查询过滤。现在消息经下一轮输入注入，意图在专属 goroutine 里直接跑，不受 3 槽 worker 池限制、随发随跑；前端保留消息框并恢复「直接继续」按钮，发送改由 SSE 承载。无 DB schema 改动。取舍：消息仅存内存、不做崩溃恢复，且发消息时该任务可能瞬时超并发一个 worker（低频场景，可接受）。

### 任务

#### 修复的问题

- 修复归档大型任务时内存耗尽（OOM）崩溃的问题：归档改为流式写入快照，不再把整个任务一次性读进内存；同时补齐冷归档路径上的三处恢复缺口——现代安装的流量只存在 SQLite 里，此前在 PostgreSQL 提交与 SQLite 提交之间崩溃会让已归档任务的流量滞留在热存储且无从恢复，现在无论有无历史目录都会写暂存日志，缺失的 `journal.json` 也按可丢弃处理。
- 修复任务较多时系统卡顿的问题：加载对话与加载界面存在明显延迟。任务列表、任务上下文与探索记录的查询一并优化，前端的仪表盘、对话页与任务详情页同步减少了重复请求。

### 资产

#### 修改的功能

- 去掉企业资产范围「最多 256 条规则」的限制：逐个 IP / 域名录入范围的企业很容易撞上这个上限，撞上之后只能拆成多个企业，而范围本身并不因为条数多就更慢。前后端与 demo mock 三处上限一并移除，单条规则仍限 1024 字符，请求正文 2 MiB 的上限保留作兜底（约合四五万条规则）。

### 技能

#### 修复的问题

- 修复上传技能压缩包报「上传失败：zip: unsupported compression」的问题：Go 标准库只内置 Store / Deflate 两种解压器，压缩软件在非默认档位下写出的 bzip2、Zstandard 包一律解不开。现在补上这两种解压器（纯 Go 实现，不引新的外部依赖）；Deflate64 / LZMA / XZ / PPMd 等确实解不了的方式，以及加密压缩包，改为在解压前就报出中文提示，直接点名是哪个文件用了哪种压缩方式、该怎么重新打包，不再把底层英文错误甩给用户。
- 修复技能内文件名校验把中文文件名判为非法的问题：路径校验原先是 `[A-Za-z0-9-_./]` 的 ASCII 白名单，压缩包里只要有一个中文命名的文件（`参考/说明.md` 之类），整包上传就会以「压缩包含非法路径」失败。改为 Unicode 黑名单：允许各种语言的文件名与空格，仍然拒绝控制字符、非法 UTF-8、零宽与双向控制字符（RLO 文件名伪装）、`\ % # ? * : " < > |` 以及 `..` / 绝对路径 / 空路径段，防目录穿越的行为不变。技能名同样放开——ASCII 仍限小写字母、数字与连字符（agentskills.io 规范），中文等非 ASCII 字母可直接作技能名，但不接受空格、点和路径分隔符。
- 修复 Windows 压缩软件打出的中文包解压后文件名乱码或整包被拒的问题：这类 zip 不置 UTF-8 标志位、按 GBK 写文件名，现在按 GBK 兜底解码后再做路径校验。同时 `name: "中文技能"` 这种带引号的 frontmatter 也能正确取到技能名。

### UI

#### 新增的功能

- 发现页新增「全部发现」平铺视图并设为默认，与原「按任务分组」视图通过页头 Tab 切换：分组视图要逐个任务展开才看得到漏洞，只想跨任务扫一眼列表时反而绕路。平铺视图是一张跨任务大表（每页 10/20/50/100 条），行为与分组视图完全一致——勾选导出、行内展开看证据与详细报告、行内改名称/类别/严重度、改处置状态、深入、删除。两个视图共用统计卡片与筛选条，切换不丢筛选，当前视图与筛选项一并记在本地；轮询只打当前视图，行内改动会同步写两边缓存，切过去不会看到过期数据。
- 发现页新增「按资产」视图：左侧资产树（企业 → 根域名 / IP → 子域名 → 服务 → 接口，企业层只在资产确实有归属时才出现），右侧是选中节点整棵子树下的发现，与另外两个视图共用同一张表和同一批筛选条件。树只收有发现的资产，祖先链按需补齐（发现只挂在最深的接口上时，上面几层照样能拼出来），节点上的计数是子树聚合并按发现去重的；资产已删除或本就没关联资产的发现进「未关联资产」桶。与另外两个视图不同，资产视图不轮询——进入视图、改筛选、页内增删改发现、或点树上的刷新按钮时才查询，左树是导航结构，没必要每 5 秒重算。树上每层只显示相对上一层的增量（子域名去掉根域名后缀、服务显示 `https :443`、接口只显示路径），完整值在悬停提示与面包屑里；节点过多时整层丢弃接口/服务层级并给出提示，计数仍计入上层。

#### 修复的问题

- 修复手机端会话详情里会话记录被挤压看不全的问题：窄屏下折叠会话列表，把宽度让给记录本身。

### 依赖

#### 修改的功能

- 升级 norma v0.3.2 → v0.3.3：新增 `Config.MaxTokensField`，让 OpenAI Chat Completions 的输出上限可以改发 `max_completion_tokens`（推理模型只认这个键）。两个键互斥、只发其中一个，默认仍是 `max_tokens`。
- 升级 `golang.org/x/mod` v0.37.0 → v0.40.0，修复两处依赖安全告警。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)
- [@begininvoke](https://github.com/begininvoke)

## [0.3.6] - 2026-08-27

### LLM

#### 修复的问题

- 修复「非流式」开关保存后重新打开又变回「流式」的问题（#69）：配置列表接口的 DTO 漏了 `streaming` 字段，响应从不返回它，前端读到 `undefined` 后一律回落成默认流式；实际写入与 DB 存储本无问题，只是读不回来。DTO 补回该字段（不加 `omitempty`，`false` 也必须出现在响应里）。
- 测试连接改为校验模型确有回复、并按该配置真实的收发模式来测（#65）：此前只判 HTTP 是否成功，请求通但模型零回复（思考烧光预算 / 正文被安全策略吞掉 / 兼容层丢 `content`）也报「连接成功」，与会话里「不回话」的表现割裂；且测试恒走流式，非流式配置测的其实是另一条通道。现在空回复直接判失败、成功时在提示里展示模型回复，并把当前流式开关一并带入测试，让「测试通过」与「会话跑得通」保持一致。

### Agent

#### 修改的功能

- `list_facts` 改为分页 + 关键词过滤，避免事实多时单次调用撑爆上下文（#74）：默认返回最新 20 条，支持 `limit`（上限 100）/ `before` 游标 / `q` 摘要关键词，返回 `{facts, total, has_more, next_before}`；单条 summary 过长按字数截断（全文仍走 `node_detail`）。worker / planner 提示词同步为分页语义。旧库通过一次性迁移把新参数 schema 刷进工具目录表（`SeedTool` 首插入only，否则工具管理页显示「无参数」）。

### 工具

#### 新增的功能

- 「工具执行」页新增工具调用次数统计（#72）：工具栏「统计」按钮打开弹窗，按工具展示调用次数、占比与失败次数（次数降序）；沿用列表的任务 / 关键词筛选，统计整个结果集而非当前页，弹窗打开时才拉取。

### 依赖

#### 修改的功能

- 升级 norma v0.3.1 → v0.3.2：修复 OpenAI 系响应里被静默丢弃的 reasoning/refusal（Responses 补 `reasoning_text`）、reasoning 字段三名去重、空响应（零内容块）有界重试、压缩边界切断工具配对导致的网关 400（同时修复已烤进 transcript 的存量孤儿）。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.5] - 2026-08-25

### LLM

#### 新增的功能

- 每个 LLM 配置支持流式/非流式切换（默认流式）：开走流式 SSE；关走真·非流式（`stream:false`、一次性返回完整 JSON），可绕开部分网关糟糕的 SSE 实现（空帧、思考字段丢帧），代价是失去运行中的实时进度与实时 Token 计数。worker / planner / mainagent / chat / goals 均按当前激活配置动态取值；`llmpool` / `llmrec` / 任务运行时三层 Provider 包装均兼容非流式；`llm_profiles` 新增 `streaming` 列并 `ALTER` 补旧库（默认 `true`，旧配置无感）。
- 支持 OpenAI Responses API 格式的 LLM 配置：每个配置新增第三种格式 `openai-responses`（打 `POST /v1/responses`），与 Chat Completions / Anthropic 并列；`BaseURL` 归一化、默认模型 `gpt-5`；`llm_profiles` 的 `format` 约束加入 `openai-responses` 并幂等迁移补旧库；前端格式下拉新增「OpenAI (Responses API)」。依赖升级 norma v0.3.1（含 `reasoning_content` 回传修复）。
- 录制 LLM 请求/响应 HTTP 原文：在 HTTP transport 层捕获真实 wire body，保留归一化视图看不到的工具 schema、`tool_use` 块与原始 SSE 帧；norma 内部重试的多次尝试逐次保留；`llm_records` 新增 `raw_request` / `raw_response` 两列并 `ALTER` 补旧库；录制页详情面板增加「原文」视图切换与请求/响应复制按钮（兼容非安全上下文的 `execCommand` 回退）。

### 对话

#### 修改的功能

- 会话列表多选改为「多选」模式开关：默认列表不再常驻每行勾选框（观感更干净），表头改为「共 N 个 + 多选」按钮；点「多选」进入选择模式（勾选框、全选、批量删除），「完成」退出并清空选择，批量删除全部成功后自动退出（有失败则留在选择模式便于重试）；单条重命名 / 置顶 / 删除仍走每行 ⋯ 菜单。

### UI

#### 修改的功能

- 任务管理、会话操作与流量查看体验增强（#57）：任务列表列排序偏好可持久化记忆、行内重命名改用图标直接触发（不再经菜单）、抽屉（sheet）交互与流量查看细节优化。

#### 修复的问题

- Worker 资产标签只显示域名与 IP，并正确处理空标签的场景。

### Agent

#### 新增的功能

- planner 判目标时新增「量化验收核对」：目标含可量化验收条件（资产测试覆盖度达到 X%、拿到 N 个 flag、获得某权限）时，`prove_goal` 前必须核对 `graph_overview` 的实测值（`coverage.pct`、findings 计数等），实测未达标则禁止 `prove_goal`、改为派意图补足差距，不得以「主要部分已完成/大体达成」为由提前标 met。修复了目标要求覆盖度 100%、实测仅 40% 却被判完成的问题。

#### 修改的功能

- 重写 planner 提示词中「本轮 0 意图」的判定依据：原文将 0 意图描述为「最常见、最重要的原则」，会让规划者在目标未达成、范围内仍有未测面时过早收手。现改为只在两种具体情况下才应产出 0 意图——① 想到的方向都已被 open/running/recent_done 意图覆盖；② 下一步依赖当前正在运行的 work 的产出、而产出尚未出现（应等其跑完、图更新后的下一次唤醒再规划）。并补充反向约束：确有未被覆盖且不依赖在跑 work 的新方向、或目标未达成且仍有未测面时，不要因「0 意图常见」而收手。
- 强化 worker 提示词中「否定结论的证据门槛」：对「不可注入/端口关闭/无登录入口」等可能让规划者放弃一整条方向的否定结论，要求下结论前先穷尽该意图内的合理手段（换编码/参数/路径/方法）；手段未走完或证据偏弱一律标 `confidence=inferred`，避免用轻率的 `observed` 否定把整条路线焊死（任务早期的错误否定尤其会把方向带偏且难以自愈）。
- 上述 planner / worker 默认提示词变更通过一次性迁移（`reseedPlannerPrompt` / `reseedWorkerPrompt`，各带 settings flag 守卫）追加为新版本并切为当前版本；旧版本保留在版本历史中，自定义过提示词的用户可在版本记录里恢复。

### 运维

#### 新增的功能

- 新增 `reset-password.sh` 重置管理员（用户名固定 `ARTEX`）密码：支持 local / docker 两种部署，连接信息可显式指定或自动从 `--dsn`/`$ARTEX_PG_DSN`/`config.json` 读取；在库内用 `pgcrypto` 生成与后端登录兼容的 bcrypt 哈希并写回 `settings.auth.password_hash`，重置后无需重启服务。密码经环境变量传入、不进入进程 argv，并做转义防注入。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

## [0.3.4] - 2026-08-24

### UI

#### 新增的功能

- 任务列表勾选多个任务后可批量修改分类，目标分类支持「未分类」以将任务移出当前分类；整批写入在一个事务内完成，失败项只会是勾选后已被删除的任务。

#### 修改的功能

- 新建任务的「任务分类」由下拉选择改为可搜索输入框：输入即过滤已有分类，库里没有的名称回车（或点下拉里的「创建」）即时新建并选中，选中项以可移除的 tag 展示；仍限单个分类。

### 对话

#### 修复的问题

- 修复会话已选定 LLM 配置、但全局无激活配置时，发送消息被「LLM 未配置，无法对话」拦截的问题。发送前的检查原本只看全局激活配置，而实际执行会优先用会话所选配置，两处解析逻辑不一致；现统一为同一套（会话/Agent 绑定优先，全局兜底）。
- 无法对话时的提示按状态细分：完全没有配置提示「添加配置」，有配置但未激活提示「激活或为本会话指定一个配置」，不再一律显示「未配置」，便于定位。

### Agent

#### 新增的功能

- 目标已全部达成的任务，主 Agent 经 `add_intent` 下发的意图可被 Worker 直接领取执行、跑完即止：此时 Planner 不再运行（任务无 open 目标即不进规划），避免其重判目标达成而取消刚下发的意图；frontier 抽干后任务回到已完成。主 Agent 下发意图前会依据意图内容反问用户是否将其登记为正式目标，登记则任务恢复常规自主规划。

#### 修改的功能

- `get_worker_trace` / `get_task_worker_trace` 的 `step_ids` 超过一次上限（5 个）时不再直接报错，改为返回前 5 步的完整内容，并在结果中通过 `returned_step_ids` / `omitted_step_ids` / `notice` 告知本次取了哪些、还有哪些未取，并提示「若已足够则无需再取」。传入的重复与非法 id 会先去重、剔除后再计数。

#### 修复的问题

- 任务列表改为按任务 id 降序（最新创建在最前），替换原先的按创建时间排序。同一时刻创建的多个任务时间戳相同、排序不稳定，配合每 10 秒轮询和内存 map 的随机遍历，会导致它们在列表里频繁互换位置。

### 资产

#### 修复的问题

- 修复企业归属重算被单行脏数据打挂：`assets.ip` 存了主机名（Agent 或资产 API 写入）时，`a.ip::inet` 会抛 `22P02`，导致新增/修改企业资产范围和删除企业全部失败并回滚。改用安全转换 `try_inet()`，非法值跳过而不是中断整条语句。
- 无法解析的 `ip` 不再静默跳过：企业范围保存后会明确提示有多少条资产的 `ip` 不是合法 IP（含具体 id 和取值），提醒这些资产不会被 IP/CIDR 规则归属；同一信息也写入服务端日志，覆盖没有前端响应的路径（删除企业、scopesentry 同步、Agent 写入）。
- 任务测试范围的 IP/CIDR 匹配同步改用 `try_inet()`，替换原先只检查字符集的正则守卫（`abc.def` 这类全 hex 字母的主机名此前仍会漏过并触发同样的报错）。

#### 修改的功能

- `ip`、`service`、`endpoint` 资产的 `ip` 字段不再接受主机名：`insert_assets` 和资产 API 会逐条返回带 `index` 的错误，并直接给出改正方法（改用 `type=subdomain` 填 `domain`，或先解析 A/AAAA 记录），Agent 可据此自行修正后重插。同批次中的其他资产不受影响，照常入库。

### 贡献者

- [@neouks](https://github.com/neouks)

## [0.3.3] - 2026-08-23

### Worker

#### 新增的功能

- 运行中的 Worker 支持单项暂停、恢复和取消；暂停保留意图、事实与漏洞，取消会在执行退出后事务性清理当前意图及其直接产物。
- 增加 `paused` 意图状态、执行栅栏和具名终止原因，防止暂停、取消或任务删除后出现迟到黑板写入。
- 增加可选任务并发上限；新建、恢复、漏洞深入和队列补位统一通过持久化 FIFO 准入路径。

#### 修改的功能

- Worker 单次运行墙钟默认时长由 600 秒调整为 1200 秒；超时任务复活后在下一次真实执行时重新计时。
- Worker、Planner 和主 Agent 的真实执行状态统一驱动任务状态徽标，修复 Worker 运行时仍显示“空闲”的问题。
- Worker 会话保留单项控制和当前会话 Token 汇总，模型名称移动到当前会话标题右侧展示。

#### 删除的功能

- 删除 Worker 多选、全选及批量暂停/继续界面，同时移除 Worker 批量控制 API 和 Mock 契约。
- 删除 Worker 列表行中的 Token 徽标与 Tooltip，底层完整 Token 账本和任务聚合接口继续保留。

### LLM

#### 新增的功能

- 任务支持有序 LLM 配置链；明确识别供应商额度不足时自动切换下一配置，并持久化当前配置、耗尽状态和错误摘要。
- 运行中和暂停任务支持编辑完整配置链、调整顺序和手动切换当前配置，从下一次 LLM 调用生效。
- 自动切换、手动切换和全链耗尽写入结构化系统活动，并通过任务活动流弹出可去重提醒。
- 增加任务角色模型解析接口，统一解析 Main Agent、Planner 和 Worker 下一次调用使用的配置与模型。
- 增加可选的全局 LLM Pool，支持配置调用顺序、指定模型失败兜底、健康状态、冷却恢复和手动重置。
- 增加始终开启的 LLM 用量账本，按任务、会话、模型和配置聚合输入、输出及缓存 Token。

#### 修改的功能

- 目标拆解、Planner、Worker 和主 Agent 共享任务级 LLM runtime（解析优先级见下）。
- 故障转移只响应明确的额度、余额或账单错误；普通限流、鉴权、网络、服务端和上下文错误不会错误切换。
- LLM 配置页改为配置卡片列表和右侧抽屉编辑，并提供 Pool 轮询顺序、优先级、排除项、健康状态和恢复操作。
- 配置链耗尽信息支持窄屏换行；当前模型由会话列表图标改为当前会话标题旁的文字标签和完整 Tooltip。
- 任务内各角色解析 LLM 的顺序调整为「Agent 绑定 → 任务配置链 → 全局」：显式绑定模型的角色始终跑在该模型上，未绑定角色才落到任务链，任务链为空时再落到全局。
- 出站代理留空即直连，不再回退 `HTTP_PROXY`/`HTTPS_PROXY` 环境变量（显式 `ARTEX_LLM_PROXY` 不受影响）；代理输入支持带账号密码的 `socks5://user:pass@host:port`。

#### 修复的问题

- 提交前（尚未产出任何输出）的瞬时流式失败在同一 provider 上安全退避重试，显著减少「只跑了一两个工具就中断、无总结、终态 `model_error`」的情况；额度耗尽、上下文过长和 4xx 确定性错误不重试，仍分别交由故障转移与压缩恢复处理。

#### 删除的功能

- 删除会话列表中的 LLM 图标式标识，避免与 Worker 状态图标混淆。

### UI

#### 新增的功能

- 任务支持全局分类的创建、重命名、删除和筛选；新建任务可直接选择分类。
- 增加全局任务模板 CRUD 和右侧管理抽屉；新建任务可加载预设描述与目标，也可将当前内容另存为模板。
- 新建任务支持关联多个来源任务和多个企业资产范围；企业范围通过单个多行文本框自动识别域名、URL、IP、CIDR、ICP 和企业关键词。
- 任务测试资产支持实时新增和删除，记录人工、企业、继承或 Agent 发现等来源；Worker 会话标题旁显示当前测试资产及来源摘要。
- 发现页按任务分组并提供组内独立分页，支持为漏洞填写描述并创建高优先级深入意图。
- 对话支持重命名、置顶、取消置顶和删除；任务列表支持当前页批量暂停与继续。
- 流量详情和工具执行详情改为右侧抽屉；HTTP 报文补齐 `Host` 并高亮请求行、状态码、Header、JSON 和标记语言正文。
- 任务列表操作列新增「详情」与「暂停/继续」按钮；会话发送键位可在系统设置中配置（`Enter` / `Cmd+Enter` 等），Web 搜索区新增代理输入框。
- 会话标题右侧徽标改为显示 LLM 配置名称，模型 ID 移至 hover Tooltip；任务可设置可选名称，任务列表新增名称列与搜索（空则回退到描述）。
- 技能页增加使用次数、最近使用时间和缺失依赖统计，便于定位未生效或未安装的技能。

#### 修改的功能

- 任务标题改为可聚焦详情链接；任务资产、企业资产、发现任务组和组内漏洞使用服务端真实分页、稳定排序与精确总数。
- 新增企业改用右侧抽屉，范围录入统一为多行文本并提供实时识别、校验和类型预览。
- 主 Agent 输入框支持自动增长、`Enter` 发送、`Shift+Enter` 换行，并避免中文输入法组合态误发送。
- Agent 预览、任务报告和相关详情统一使用共享 Markdown 渲染；删除确认、长错误和移动端抽屉宽度统一修复。
- 任务模板选择框以模板名称显示和搜索、以模板 ID 提交；恢复系统原始字体尺寸，应用版本统一显示为 `0.3.3`。
- 任务总计和当前会话 Token 只高亮输入、缓存读取和输出数值；发送按钮使用更简洁的上箭头图标。
- 任务总览的测试范围显示企业名称而非 ID。

#### 修复的问题

- 含点号的普通文本不再被误判为 ICP 备案号。
- 修复变量目录中与全局运行时变量（如 `{{.Now}}`）撞名，导致 Agent 编辑器变量列表渲染出重复 key 的问题。

#### 删除的功能

- 删除任务卡片独立“进入”按钮，统一点击任务标题进入详情。
- 删除仪表盘“新建任务”按钮、新增企业的 Logo URL 输入项，以及发现页顶部和任务分组中的漏洞数量 Badge。
- 撤销全局字体增大 10% 的样式，并删除会话列表中的 Worker 选择框、模型图标和行级 Token 统计。

### Agent

#### 新增的功能

- 新任务可直接关联多个已有任务，实时只读继承直接来源任务的目标、事实、漏洞、已完成意图、资产范围和黑板上下文。
- 黑板读取工具支持按需查询来源任务节点、事实、漏洞和执行轨迹；继承节点带来源标记且所有写工具拒绝修改。
- 企业范围工具支持域名、URL、IP、CIDR、ICP 和企业关键词；关键词仅作为 Agent 范围提示，不参与资产自动归属。
- 漏洞深入操作会在原任务创建带资产锚点和 `derived_from` 边的高优先级人工 Worker 意图。
- 总览新增「目标管理」卡片，支持人工查看、新增、修改和删除目标；新增或修改会通知 Planner 并复活任务，删除硬删目标节点（级联删边与锚点）但不复活。
- 主 Agent 默认获得 `steer_work` 工具，可对运行中的 Worker 实时注入纠偏指令而不打断、不丢失进展（仍校验意图归属本任务）。

#### 修改的功能

- 来源任务意图不进入新任务 frontier，新任务继续使用独立 exploration、执行队列、工作目录和对话历史。
- 删除运行中的意图不再销毁数据：改为停到 `stopped`、要求填写删除原因、把原因作为事实挂到该意图并写入 payload，规划者按 `cancelled` 触发感知（保留意图内容与原因）。
- 主 Agent 对话改为服务端活动流驱动，发送失败可恢复输入；打开会话时自动贴底并在详情懒加载后保持最后回复可见。
- 任务暂停会终止当前 Main Agent、Planner 和 Worker 调用，但不阻止暂停期间用户主动发起新的主 Agent 编排会话。
- 取消、关闭和流式中断统一保留真实终止原因、已生成内容、运行轮数、耗时、Token 与未返回工具调用。

#### 删除的功能

- 删除主 Agent 客户端乐观消息回显，避免暂停、失败或并发活动下出现重复消息和跨会话串流。

### 约束

#### 新增的功能

- 目标拆解阶段先抽取操作约束（allow/deny）再拆目标，主 Agent 运行时可补充；约束按最高优先级注入 Planner 与 Worker 系统提示，去偏后多样性与拓面探索显式服从约束。
- 总览新增「约束管理」卡片与增删改接口；约束注入范围可按 Planner / Worker 分别开关（默认都开，每轮读取、即时生效）。新表 `task_constraints` 使用 `CREATE TABLE IF NOT EXISTS`，旧库自动补建。

### 拦截

#### 新增的功能

- 命令拦截在正则/字符串规则之外新增模型兜底审批：一条规则都未命中时由模型做 `ALLOW`/`ASK`/`DENY` 语义判定，失败回退动作与审批超时动作可配置；拦截页拆分「拦截规则 / 模型配置」两个 Tab，模型判定结果标注 `[模型]` 前缀与理由。

#### 修复的问题

- 加固裁判输出解析，避免正确的 `DENY` 判定被误当作放行。

### 流量

#### 修改的功能

- 流量录制改为整条 exchange 落 SQLite（大正文溢出到按 hash 去重的 blob 桶），文本正文建 trigram 全文索引，支持任意子串与中文搜索；删除退化为单条 SQL 事务，从数小时降到毫秒级且期间不再停摆录制。新增大 body 流式下载与 `traffic_search` 全文参数；旧文件树数据免迁移，仍可读、可搜、可删。

### 任务与资产

#### 新增的功能

- 创建任务新增「资产覆盖度功能」开关（默认开）：关闭后不计算与展示覆盖度、态势图只显示资产、不自动累积 `task_scope`，相关工具从 Planner / 主 Agent 剔除；企业关联不受此开关影响。
- `insert_assets` 每条资产新增 `related` 标记（默认 `true`）：仅在开启覆盖度时生效，`false` 只入共享资产库、不计入本任务覆盖度（如顺带发现的旁站或无关资产）。
- 企业范围和任务测试资产统一支持域名、URL、IP、CIDR、ICP 与关键词文本识别；域名/IP 可创建或复用全局资产，CIDR/ICP/关键词保留为任务范围上下文。

### 构建

- `build.sh --release` 支持一次构建 Linux amd64/arm64、macOS amd64/arm64 和 Windows amd64，并生成带 `skills/`、配置示例和 README 的 zip 发布包。
- 使用 Go linker 去除调试信息并生成 zip 发布包；UPX 改为显式可选，避免其自解压 ELF 在部分 Linux 环境启动时发生段错误。
- Release Workflow 对 Linux amd64 二进制执行启动冒烟测试，并随发布包提供 `SHA256SUMS`。

### 贡献者

- [@neouks](https://github.com/neouks)

## [0.3.2] - 2026-08-20

### Added

- 新建任务支持关联多个已有任务，实时、只读继承直接来源任务的事实、漏洞、已完成意图、资产范围和黑板上下文；新任务仍使用独立的执行队列、工作目录和会话历史。
- 任务支持有序 LLM 配置链。明确识别到供应商额度不足时自动切换到下一配置，并持久化当前配置、耗尽状态和结构化审计活动。
- 运行中和暂停任务支持编辑 LLM 配置链、调整顺序及手动切换当前配置；自动切换、手动切换和全链耗尽会在任务详情页提示。
- 运行中的 Worker 支持暂停、恢复和取消。暂停保留黑板数据，取消会在 Worker 停止写入后事务性清理该意图及其直接产出的事实、漏洞和执行记录。
- 删除任务可选择同时清理关联资产、流量、漏洞和任务落地文件，并增加删除屏障、并发保护和可审计的删除统计。
- 增加可选的任务并发上限；达到上限的新任务按 FIFO 排队，并在运行槽位释放后自动启动。
- 增加任务资产分页、公司资产分页、任务分类统计及分页意图 Mock 契约。
- 增加 `build.sh` 单二进制构建脚本，支持静态前端导出、资源嵌入、跨平台目标和构建版本注入。

### Changed

- 任务级显式 LLM 配置链与现有全局 LLM Pool 并存；显式链继续采用严格的额度故障转移语义，无显式链时沿用 Agent 绑定和全局配置规则。
- 主 Agent 输入框支持自动增长的多行输入，`Enter` 发送、`Shift+Enter` 换行，并避免中文输入法组合态误发送。
- Planner、Worker 和主 Agent 共享任务级 LLM runtime；任务链使用候选模型中最小上下文窗口作为安全压缩阈值。
- 任务详情页按真实 LLM 调用状态展示运行、空闲和暂停状态；来源任务的事实、漏洞、意图、资产引用和图谱节点统一标记来源并保持只读。
- Agent 预览、任务报告和相关详情视图统一使用共享 Markdown 渲染组件。
- LLM 模型配置采用卡片和抽屉交互，模型列表在抽屉内支持独立滚动。
- 任务暂停不再拦截主 Agent 对话：主 Agent 编排会话独立于任务暂停，暂停中仍可继续发送新消息（暂停只终止当前进行中的那一轮）。
- Worker 单次 run 的墙钟默认时长由 600 秒调整为 1200 秒。

### Fixed

- 移除主 Agent 控制台的乐观回显，改为纯服务端数据渲染，修复暂停或发送失败等场景下消息错乱、串入其他会话内容的问题。
- 打开主 Agent 会话默认滚动到底并完整显示最后一条回复：最后一条回复的完整内容懒加载展开后自动贴底，不再被顶出屏幕。
- 修复暂停任务后主 Agent 会话仍继续运行，以及编排 Agent 暂停任务时未同步停止主 Agent 的问题。
- 修复任务完成、Planner、Worker 或主 Agent 实际运行时，任务状态徽标与操作按钮状态不同步的问题。
- 修复 Worker 取消、任务删除和并发写入之间可能产生迟到黑板写入或残留文件的问题。
- 修复 Markdown 预览失效、删除确认长文本溢出、移动端宽度和部分任务详情按钮未对齐的问题。
- 为所有 Agent 取消路径增加具名终止原因，活动详情可显示取消方、终态、运行轮数、耗时、Token 使用量和未返回的工具调用。
- 修复后端关闭时父 context 可能抢先覆盖具名 `shutdown` 原因的竞态，以及中文活动摘要按字节截断导致乱码的问题。
- 修复带部分流式输出的取消事件丢失真实终止原因的问题，同时保留取消前已生成的内容。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

[Unreleased]: https://github.com/Autumn-27/ARTEX/compare/v0.3.10...HEAD
[0.3.10]: https://github.com/Autumn-27/ARTEX/compare/v0.3.9...v0.3.10
[0.3.9]: https://github.com/Autumn-27/ARTEX/compare/v0.3.8...v0.3.9
[0.3.8]: https://github.com/Autumn-27/ARTEX/compare/v0.3.7...v0.3.8
[0.3.7]: https://github.com/Autumn-27/ARTEX/compare/v0.3.6...v0.3.7
[0.3.6]: https://github.com/Autumn-27/ARTEX/compare/v0.3.5...v0.3.6
[0.3.5]: https://github.com/Autumn-27/ARTEX/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/Autumn-27/ARTEX/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/Autumn-27/ARTEX/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/Autumn-27/ARTEX/compare/v0.3.1...v0.3.2
