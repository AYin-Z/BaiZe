// Baize 桌面端主进程（Electron 套壳）
//
// 双击启动 → 探测 http://127.0.0.1:8787/api/health + 根路径是否返回前端页面：
//   - 已在运行且根路径是前端 → 直接复用，不接管（关闭壳时不杀它）
//   - 已在运行但根路径是占位文案（旧版未内嵌前端）→ 不复用，改用备用端口跑捆绑版
//   - 未运行 → spawn 捆绑的 baize.exe（127.0.0.1 仅本机，避免暴露告警）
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

// Linux：从非 Linux 主机交叉打包的产物里没有 setuid 的 chrome-sandbox，
// Electron 会直接拒启。探测不到 setuid 就降级为 --no-sandbox。
if (process.platform === "linux") {
  const sandboxHelper = path.join(process.resourcesPath, "..", "chrome-sandbox");
  let isSetuid = false;
  try {
    isSetuid = (fs.statSync(sandboxHelper).mode & 0o4000) !== 0;
  } catch (_) {}
  if (!isSetuid) {
    app.commandLine.appendSwitch("no-sandbox");
    console.log("[baize-desktop] chrome-sandbox 未配置 setuid，已降级为 --no-sandbox");
  }
}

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

// 解析捆绑的 baize 二进制：Windows 是 baize.exe，Linux 是无扩展名的 baize。
function resolveBaizeExe() {
  const name = process.platform === "win32" ? "baize.exe" : "baize";
  const candidates = [];
  if (process.env.BAIZE_EXE) {
    candidates.push(process.env.BAIZE_EXE);
  }
  candidates.push(path.join(__dirname, name)); // 开发目录
  candidates.push(path.join(process.resourcesPath, name)); // 打包资源
  const found = candidates.find((p) => fs.existsSync(p));
  if (!found) {
    return null;
  }

  if (process.platform !== "linux") {
    return found;
  }
  // Linux：AppImage 的资源区是只读 squashfs，打包带过来的二进制可能没有执行位
  // （chmod 会 EPERM）。复制一份到 userData 并授权，保证 spawn 不报 EACCES。
  try {
    fs.accessSync(found, fs.constants.X_OK);
    return found;
  } catch (_) {
    /* 不可执行，继续复制授权 */
  }
  const binDir = path.join(app.getPath("userData"), "bin");
  fs.mkdirSync(binDir, { recursive: true });
  const target = path.join(binDir, name);
  try {
    fs.copyFileSync(found, target);
    fs.chmodSync(target, 0o755);
    console.log(`[baize-desktop] Linux: 资源内二进制不可执行，已授权副本 ${target}`);
    return target;
  } catch (err) {
    console.error("[baize-desktop] Linux 授权副本失败:", err);
    return found;
  }
}

// baize 从 cwd/config.json 读数据库配置（host/user/dbname 字段组装 DSN）。
// 壳 spawn 时把 cwd 指向 config.json 所在目录，独立启动才能连上 PostgreSQL。
// 打包资源区可能是只读的（Linux AppImage 的 squashfs）。baize 以 cwd 读 config.json，
// cwd 只读时日志等落盘会失败 → 复制一份到可写的 userData 当 cwd。
function resolveConfigDir() {
  if (process.env.BAIZE_CONFIG_DIR) {
    return process.env.BAIZE_CONFIG_DIR;
  }
  const candidates = [
    path.join(__dirname, "config.json"),
    path.join(process.resourcesPath, "config.json"),
  ];
  const found = candidates.find((p) => fs.existsSync(p));
  if (!found) {
    return app.getPath("userData");
  }
  const dir = path.dirname(found);
  if (isWritableDir(dir)) {
    return dir;
  }
  const userDir = app.getPath("userData");
  fs.mkdirSync(userDir, { recursive: true });
  try {
    fs.copyFileSync(found, path.join(userDir, "config.json"));
    console.log(`[baize-desktop] 资源区只读，已复制 config.json → ${userDir}`);
    return userDir;
  } catch (err) {
    console.error("[baize-desktop] 复制 config.json 失败:", err);
    return dir;
  }
}

// 用探针文件判断目录真可写（Windows 上 access(W_OK) 对只读目录也常返回可写）。
function isWritableDir(dir) {
  try {
    const probe = path.join(dir, `.baize-write-probe-${process.pid}`);
    fs.writeFileSync(probe, "x");
    fs.unlinkSync(probe);
    return true;
  } catch (_) {
    return false;
  }
}

// 拉根路径，判断返回的是真前端页面还是占位文案。
// 线上那台旧版 baize 的 /api/health 也返回 200，但根路径只有
// "前端未内嵌到此二进制" 纯文本——不校验的话壳会复用一台没有界面的服务。
function probeRoot(base, timeoutMs = 2000) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (v) => {
      if (!settled) {
        settled = true;
        resolve(v);
      }
    };
    const req = http.get(`${base}/`, { timeout: timeoutMs }, (res) => {
      const ct = res.headers["content-type"] || "";
      let buf = "";
      res.setEncoding("utf8");
      res.on("data", (d) => {
        buf += d;
        if (buf.length > 60000) {
          req.destroy();
        }
      });
      res.on("end", () => {
        done({
          ok: res.statusCode === 200,
          isHtml: /<html[\s>]/i.test(buf) || /text\/html/i.test(ct),
          snippet: buf.slice(0, 120).replace(/\s+/g, " ").trim(),
        });
      });
    });
    req.on("error", () => done({ ok: false, isHtml: false, snippet: "" }));
    req.on("timeout", () => {
      req.destroy();
      done({ ok: false, isHtml: false, snippet: "" });
    });
  });
}

// 找一个未被占用的端口（默认端口被占时顺延，避免启动失败）。
async function pickFreePort(candidates) {
  for (const p of candidates) {
    if (!(await checkHealth(`http://${BAIZE_HOST}:${p}`))) {
      return p;
    }
  }
  return candidates[candidates.length - 1];
}

// 确保有一个「带前端」的 baize 在跑，返回实际要加载的 URL。
async function ensureBaize() {
  const root = await probeRoot(BAIZE_URL);
  if ((await checkHealth(BAIZE_URL)) && root.isHtml) {
    console.log(`[baize-desktop] baize 已在 ${BAIZE_URL} 运行且前端可用，复用（不接管）`);
    return BAIZE_URL;
  }
  if (await checkHealth(BAIZE_URL)) {
    console.log(
      `[baize-desktop] ${BAIZE_URL} 在跑但根路径无前端页面（旧版/未内嵌，片段："${root.snippet}"），改用备用端口启动捆绑版`
    );
  }

  const exe = resolveBaizeExe();
  if (!exe) {
    const name = process.platform === "win32" ? "baize.exe" : "baize";
    throw new Error(
      `未找到 ${name}（可设置 BAIZE_EXE 环境变量指向 baize 可执行文件）`
    );
  }

  const port = await pickFreePort([
    BAIZE_PORT,
    "8789",
    "8791",
    "8793",
    "8795",
    "8797",
  ]);
  const target = `http://${BAIZE_HOST}:${port}`;

  const dataDir =
    process.env.BAIZE_DATA || path.join(app.getPath("userData"), "data");
  fs.mkdirSync(dataDir, { recursive: true });
  const configDir = resolveConfigDir();
  fs.mkdirSync(configDir, { recursive: true });

  console.log(
    `[baize-desktop] 启动 ${exe} (-addr ${BAIZE_HOST}:${port} -data ${dataDir} -proxy ${BAIZE_PROXY}, cwd=${configDir})`
  );
  baizeProc = spawn(
    exe,
    [
      "-addr",
      `${BAIZE_HOST}:${port}`,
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
    if (await checkHealth(target)) {
      console.log(`[baize-desktop] baize 就绪于 ${target}（${(i + 1) * 0.5}s）`);
      return target;
    }
    await sleep(500);
  }
  throw new Error(`baize 启动超时（15s 内 ${target} 未就绪）`);
}

function createWindow(target) {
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

  win.loadURL(target);
  return win;
}

app.whenReady().then(async () => {
  try {
    const target = await ensureBaize();
    createWindow(target);
  } catch (err) {
    dialog.showErrorBox("Baize 启动失败", String(err.message || err));
    app.quit();
  }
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
