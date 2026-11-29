# Baize 桌面端（Electron 套壳）

把 baize（单 exe = Web 管理界面 + Agent 控制台 + 流量录制代理）套成一个原生桌面应用：双击图标 → 自动拉起内嵌 baize（若未运行）→ 原生窗口加载 `http://127.0.0.1:8787` 管理界面。**后端零改动**。

## 工作原理

```
双击 Baize-Desktop.exe
  └─ 探测 http://127.0.0.1:8787/api/health
       ├─ 已在跑（用户手动起的服务）→ 复用，关闭壳时不动它
       └─ 未跑 → spawn 捆绑的 baize.exe
                 (-addr 127.0.0.1:8787 -data %APPDATA%/Baize/data -proxy 127.0.0.1:8788)
                 → 轮询就绪(≤15s) → 原生窗口加载管理界面
窗口全关 → 仅收掉本壳启动的 baize（不碰用户手动跑的服务）
```

- **端口**：管理界面 `127.0.0.1:8787`（强制仅本机，规避 baize 的"绑定所有网卡"暴露告警）；流量录制代理 `127.0.0.1:8788`
- **数据目录**：`%APPDATA%\Baize\data`（不污染 exe 目录，重装/升级不丢数据）
- **baize.exe 来源**：`desktop/baize.exe`（开发）→ `resources/baize.exe`（打包后）；可用环境变量 `BAIZE_EXE` 指定

## 开发运行

```bash
cd desktop
npm install
npm start          # 用 desktop/baize.exe 起壳
```

## 打包

```bash
cd desktop
npm run dist       # electron-builder → dist/Baize-Desktop-v0.3.35.exe（portable 单 exe）
```

产物是便携单 exe，内含 baize.exe 资源，免安装。

## 环境变量（可选）

| 变量 | 默认 | 说明 |
|---|---|---|
| `BAIZE_URL` | `http://127.0.0.1:8787` | 管理界面地址 |
| `BAIZE_HOST` | `127.0.0.1` | 拉起 baize 的监听地址（仅本机） |
| `BAIZE_PORT` | `8787` | 监听端口 |
| `BAIZE_PROXY` | `127.0.0.1:8788` | 流量录制代理地址 |
| `BAIZE_DATA` | `%APPDATA%/Baize/data` | baize 数据目录 |
| `BAIZE_EXE` | 自动探测 | 指定 baize 可执行文件路径 |

## 注意

- 壳关闭时只杀掉**本壳启动**的 baize；若你本就跑着 BAIZE 服务（如 fix-deploy-baize.bat 装的），壳复用它、关壳不停它——互不干扰。
- 端口被占用但 `/api/health` 探测失败时，壳会尝试再起一个 baize（可能端口冲突报错）；此时先确认 8787 是否被别的程序占用。
- electron-builder 首次打包需联网下载构建工具（NSIS/portable 工具链）。
