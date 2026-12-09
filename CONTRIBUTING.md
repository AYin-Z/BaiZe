# 贡献指南（CONTRIBUTING）

本仓库是 [RuoJi6/ARTEX](https://github.com/RuoJi6/ARTEX) 的增强分支，遵循 AGPL-3.0。

## 开发环境

- Go 1.26+（`go.mod` 的 toolchain 为准）
- Node 22（仅前端构建需要）
- PostgreSQL 16（后端启动/测试必需，可用 Docker 起）

```bash
# 后端
go build ./... && go vet ./...
go test ./... -race -count=1        # 需要 ARTEX_PG_DSN

# 前端（静态导出，会被 go:embed 内嵌进二进制）
cd web && npm ci && NEXT_EXPORT=1 npm run build:static
rsync -a --delete web/out/ ../server/webui/dist/
cd .. && go build -tags embedui -o artex ./cmd/baize
```

## 提交与分支

- 分支：`feat/<topic>`、`fix/<topic>`、`docs/<topic>`；`main` 保持可构建。
- 提交信息遵循 Conventional Commits：`fix(guard): ...`、`feat(ui): ...`、`ci: ...`。
- 每个行为变更必须带测试或可复现步骤；数据库变更需附带迁移/幂等 schema 变更。
- 提交前本地跑通：`gofmt -l .`（无输出）、`go vet ./...`、`go test ./... -count=1`。

## 质量门禁（CI）

`.github/workflows/ci.yml` 在 `push` 到 `main` 和 PR 时执行：

| job | 内容 |
|---|---|
| `go-test` | gofmt 检查 + `go vet ./...` + `go test ./... -race`（自带 PostgreSQL service） |
| `frontend-gate` | biome lint/check + `tsc --noEmit` |
| `skillspector-audit` | skills 目录投毒扫描（基线白名单） |

也支持手动触发：`gh workflow run ci --ref main`。

## 代码约定

- 中文注释用于解释"为什么"，不写"是什么"。
- 新增外部输入（网页/MCP/文件）进入模型上下文前，必须走不可信数据标记。
- 涉及安全边界的改动（guard / intercept / fence）必须补对抗性测试。
