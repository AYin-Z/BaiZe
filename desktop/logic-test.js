// Baize 桌面端启动逻辑验证（纯 Node，不弹窗，临时端口）
// 分支1：复用探测（:8787 是否有服务在跑）
// 分支2：spawn baize.exe 到临时端口 → 轮询 /api/health 就绪 → kill
"use strict";
const { spawn } = require("child_process");
const http = require("http");
const path = require("path");
const fs = require("fs");
const os = require("os");

function checkHealth(url, t = 1000) {
  return new Promise((r) => {
    const q = http.get(url + "/api/health", { timeout: t }, (res) => {
      res.resume();
      r(res.statusCode === 200);
    });
    q.on("error", () => r(false));
    q.on("timeout", () => { q.destroy(); r(false); });
  });
}
function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

(async () => {
  // 分支1：复用探测
  const existing = await checkHealth("http://127.0.0.1:8787");
  console.log(
    "[branch-reuse] :8787 health =",
    existing,
    existing ? "-> 复用分支 OK（壳不接管）" : "-> 未在跑（走 spawn 分支）"
  );

  // 分支2：spawn 到临时端口
  const port = 18789;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "baize-dt-"));
  const proc = spawn(
    path.join(__dirname, "baize.exe"),
    ["-addr", `127.0.0.1:${port}`, "-data", path.join(tmp, "data"), "-proxy", `127.0.0.1:${port + 1}`],
    // cwd=__dirname：baize 读 <cwd>/config.json 的数据库配置（独立启动连 PG）。
    { stdio: "ignore", windowsHide: true, cwd: __dirname }
  );
  let ready = false;
  const t0 = Date.now();
  for (let i = 0; i < 30; i++) {
    if (await checkHealth(`http://127.0.0.1:${port}`)) { ready = true; break; }
    await sleep(500);
  }
  console.log("[branch-spawn] 就绪 =", ready, `(${((Date.now() - t0) / 1000).toFixed(1)}s)`);
  proc.kill();
  await sleep(800);
  console.log("[branch-spawn] 已 kill, exitCode =", proc.exitCode);
  fs.rmSync(tmp, { recursive: true, force: true });
  process.exit(ready ? 0 : 1);
})();
