# Baize 桌面端（Electron 套壳）

把 baize（单 exe = Web 管理界面 + Agent 控制台 + 流量录制代理）套成一个原生桌面应用：双击图标 → 自动拉起内嵌 baize（若未运行）→ 原生窗口加载 `http://127.0.0.1:8787` 管理界面。**后端零改动**。

## 工作原理

```
双击 Baize-Desktop.exe
  └─ 探测 http://127.0.0.1:8787/api/health + 根路径是否为前端页面
       ├─ 已在跑且根路径是 <html> → 复用，关闭壳时不动它
       ├─ 已在跑但根路径是占位文案（旧版未内嵌前端）→ 不复用，
       │    顺延端口 8789/8791/8793/8795/8797 起捆绑版并加载该端口
       └─ 未跑 → spawn 捆绑的 baize.exe
                 (-addr 127.0.0.1:<port> -data %APPDATA%/Baize/data -proxy 127.0.0.1:8788)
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

## 打包（双平台）

**Linux 版必须先交叉编译内嵌二进制**（bundle 里没有 exe 能跑）：

```bash
cd <repo-root>
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
  go build -tags embedui -trimpath -ldflags "-s -w -buildid=" \
  -o desktop/baize-linux-amd64 ./cmd/baize
```

```bash
cd desktop
npm run dist:win          # → dist/Baize-Desktop-<ver>-win-x64.exe（portable 单 exe）
npm run dist:linux        # → AppImage + deb（仅 Linux 主机可用，见下）
```

- **Windows**：portable 单 exe，内含 `baize.exe` + `config.json`，免安装。
- **Linux**：`--linux dir` 可在任意平台出 `dist/linux-unpacked`（自解压即用）；
  **AppImage / deb 必须在 Linux 主机上打**——electron-builder 的 app-builder
  工具链在 Windows 上缺 linux-amd64 产物。在 Linux 上跑 `./build-linux.sh`。

产物里 `config.json` 必须一起打包，否则打包版 `resolveConfigDir` 只能落到 userData，
baize 找不到数据库配置会启动即退出。

Linux 上打包资源区（AppImage 的 squashfs）只读，二进制可能没有执行位。
壳会先探测 `X_OK`，不行就把 `baize` 复制到 `%APPDATA%/bin` 并 `chmod 755` 再启动。

## 冒烟测试（不装壳，直接验关键链路）

```bash
cd desktop
node smoke-test.js     # 起捆绑 baize.exe → 断言根路径返回 <html>
SMOKE_PORT=8793 node smoke-test.js
```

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
- 8787 被别的程序占用、或跑着**没有前端**的旧版时，壳会自动顺延到 8789/8791/8793/8795/8797，窗口加载实际端口；不会强行抢 8787。
- electron-builder 首次打包需联网下载构建工具（NSIS/portable 工具链）。
