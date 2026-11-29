// Baize 桌面端主进程（Electron 套壳）
//
// 双击启动 → 探测 http://127.0.0.1:8787/api/health：
//   - 已在运行（用户手动起的服务）→ 直接复用，不接管（关闭壳时不杀它）
//   - 未运行 → spawn 捆绑的 baize.exe（-addr 127.0.0.1:8787，仅本机，避免暴露告警）
//     → 轮询等待就绪 → 原生窗口加载管理界面
// 窗口全关 → 仅当本壳启动了 baize 时才收掉它（避免孤儿进程），用户手动跑的不动。
//
// 依赖路径（按优先级）：
//   env.BAIZE_EXE  >  __dirname/baize.exe（开发）  >  process.resourcesPath/baize.exe（打包）
// 数据目录：%APPDATA%/<appId>/data（默认 env.BAIZE_DATA 可覆盖），不污染 exe 目录。
"use strict";

const { app, BrowserWindow, shell, dialog } = require("electron");
const { spawn } = require("child_process");
const http = require("http");
const path = require("path");
const fs = require("fs");

const BAIZE_URL = process.env.BAIZE_URL || "http://127.0.0.1:8787";
const BAIZE_HOST = process.env.BAIZE_HOST || "127.0.0.1";
const BAIZE_PORT = process.env.BAIZE_PORT || "8787";
const BAIZE_PROXY = process.env.BAIZE_PROXY || "127.0.0.1:8788";

let baizeProc = null;
let startedByUs = false;

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

// 探测 baize 是否已就绪（/api/health 返回 200）。
function checkHealth(url, timeoutMs = 1000) {
  return new Promise((resolve) => {
    const req = http.get(`${url}/api/health`, { timeout: timeoutMs }, (res) => {
      res.resume();
      resolve(res.statusCode === 200);
    });
    req.on("error", () => resolve(false));
    req.on("timeout", () => {
      req.destroy();
      resolve(false);
    });
  });
}

// 解析捆绑的 baize.exe 路径。
function resolveBaizeExe() {
  if (process.env.BAIZE_EXE && fs.existsSync(process.env.BAIZE_EXE)) {
    return process.env.BAIZE_EXE;
  }
  const dev = path.join(__dirname, "baize.exe");
  if (fs.existsSync(dev)) {
    return dev;
  }
  const packed = path.join(process.resourcesPath, "baize.exe");
  if (fs.existsSync(packed)) {
    return packed;
  }
  return null;
}

// baize 从 cwd/config.json 读数据库配置（host/user/dbname 字段组装 DSN）。
// 壳 spawn 时把 cwd 指向 config.json 所在目录，独立启动才能连上 PostgreSQL。
// 解析顺序：env.BAIZE_CONFIG_DIR > exe 同级（开发/打包 resources）> userData。
function resolveConfigDir() {
  if (process.env.BAIZE_CONFIG_DIR) {
    return process.env.BAIZE_CONFIG_DIR;
  }
  if (fs.existsSync(path.join(__dirname, "config.json"))) {
    return __dirname;
  }
  const resDir = process.resourcesPath;
  if (fs.existsSync(path.join(resDir, "config.json"))) {
    return resDir;
  }
  // 默认 userData：用户把 config.json（database 配置）复制到这里即可独立启动。
  return app.getPath("userData");
}

// 确保 baize 在跑：已在跑则复用，否则 spawn 并等待就绪。
async function ensureBaize() {
  if (await checkHealth(BAIZE_URL)) {
    console.log(`[baize-desktop] baize 已在 ${BAIZE_URL} 运行，复用（不接管）`);
    return;
  }

  const exe = resolveBaizeExe();
  if (!exe) {
    throw new Error(
      "未找到 baize.exe（可设置 BAIZE_EXE 环境变量指向 baize 可执行文件）"
    );
  }

  const dataDir =
    process.env.BAIZE_DATA || path.join(app.getPath("userData"), "data");
  fs.mkdirSync(dataDir, { recursive: true });
  const configDir = resolveConfigDir();
  fs.mkdirSync(configDir, { recursive: true });

  console.log(
    `[baize-desktop] 启动 ${exe} (-addr ${BAIZE_HOST}:${BAIZE_PORT} -data ${dataDir} -proxy ${BAIZE_PROXY}, cwd=${configDir})`
  );
  baizeProc = spawn(
    exe,
    [
      "-addr",
      `${BAIZE_HOST}:${BAIZE_PORT}`,
      "-data",
      dataDir,
      "-proxy",
      BAIZE_PROXY,
    ],
    // cwd 指向 config.json 所在目录：baize 会读 <cwd>/config.json 的数据库配置。
    // 无 config.json 时 baize 会退出（需先配数据库或启动 BAIZE 服务）。
    { stdio: "ignore", windowsHide: true, cwd: configDir }
  );
  startedByUs = true;

  baizeProc.on("error", (err) => {
    console.error("[baize-desktop] baize 进程错误:", err);
  });
  baizeProc.on("exit", (code) => {
    console.log(`[baize-desktop] baize 进程退出 code=${code}`);
  });

  // 轮询等待就绪（最多 15s）。
  for (let i = 0; i < 30; i++) {
    if (await checkHealth(BAIZE_URL)) {
      console.log(`[baize-desktop] baize 就绪（${(i + 1) * 0.5}s）`);
      return;
    }
    await sleep(500);
  }
  throw new Error("baize 启动超时（15s 内未就绪）");
}

function createWindow() {
  const win = new BrowserWindow({
    width: 1280,
    height: 860,
    autoHideMenuBar: true,
    title: "Baize",
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
    },
  });

  // 前端里的外部链接（target=_blank）走系统浏览器，不在壳里开新窗。
  win.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url);
    return { action: "deny" };
  });

  win.loadURL(BAIZE_URL);
  return win;
}

app.whenReady().then(async () => {
  try {
    await ensureBaize();
  } catch (err) {
    dialog.showErrorBox("Baize 启动失败", String(err.message || err));
    app.quit();
    return;
  }
  createWindow();
});

app.on("window-all-closed", () => {
  // 仅收掉本壳启动的 baize；用户手动跑的服务（startedByUs=false）不动。
  if (baizeProc && startedByUs) {
    console.log("[baize-desktop] 窗口全关，收掉本壳启动的 baize");
    try {
      baizeProc.kill();
    } catch (e) {
      console.error("[baize-desktop] 停止 baize 失败:", e);
    }
  }
  app.quit();
});
