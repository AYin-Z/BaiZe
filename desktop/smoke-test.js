// 端到端冒烟：直接 spawn 捆绑的 baize.exe，验证「根路径返回真前端」这条关键链路。
// 这正是修复后桌面端会走的分支（线上旧服务无前端 → 改用捆绑版）。
// 运行：node smoke-test.js   端口可用 SMOKE_PORT 覆盖。
"use strict";

const { spawn } = require("child_process");
const http = require("http");
const path = require("path");
const fs = require("fs");

const PORT = process.env.SMOKE_PORT || "8793";
const EXE = path.join(__dirname, "baize.exe");
const DATA = path.join(__dirname, "_smoke_data");
const BASE = `http://127.0.0.1:${PORT}`;

function get(p) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (v) => {
      if (!settled) {
        settled = true;
        resolve(v);
      }
    };
    const req = http.get(BASE + p, { timeout: 5000 }, (res) => {
      const ct = res.headers["content-type"] || "";
      let b = "";
      res.setEncoding("utf8");
      res.on("data", (d) => (b += d));
      res.on("end", () =>
        done({ code: res.statusCode, ct, body: b, isHtml: /<html[\s>]/i.test(b) })
      );
    });
    req.on("error", () => done({ code: 0, ct: "", body: "", isHtml: false }));
    req.on("timeout", () => {
      req.destroy();
      done({ code: 0, ct: "", body: "", isHtml: false });
    });
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  if (!fs.existsSync(EXE)) {
    console.log(`[smoke] 缺少 ${EXE}`);
    process.exit(2);
  }
  fs.mkdirSync(DATA, { recursive: true });

  const proc = spawn(
    EXE,
    ["-addr", `127.0.0.1:${PORT}`, "-data", DATA, "-proxy", "127.0.0.1:8788"],
    { cwd: __dirname, windowsHide: true, stdio: ["ignore", "ignore", "pipe"] }
  );
  let errOut = "";
  proc.stderr.on("data", (d) => (errOut += d));

  let healthy = false;
  let took = 0;
  for (let i = 0; i < 40; i++) {
    const h = await get("/api/health");
    if (h.code === 200) {
      healthy = true;
      took = (i + 1) * 0.5;
      break;
    }
    await sleep(500);
  }
  console.log(`[smoke] /api/health = ${healthy}（就绪耗时 ${took}s）`);

  const root = await get("/");
  console.log(
    `[smoke] GET / -> status=${root.code} len=${root.body.length} isHtml=${root.isHtml}`
  );
  console.log(
    `[smoke] root head: ${root.body.slice(0, 160).replace(/\s+/g, " ").trim()}`
  );

  // 顺带确认观测端点在
  const drift = await get("/api/guard/intent-drift/recent?limit=1");
  console.log(`[smoke] /api/guard/intent-drift/recent -> status=${drift.code}`);

  const pass = healthy && root.isHtml;
  console.log(`[smoke] 结论: ${pass ? "PASS（捆绑版可独立提供前端界面）" : "FAIL"}`);
  if (!pass && errOut) {
    console.log("[smoke] stderr tail:", errOut.slice(-600));
  }

  proc.kill("SIGTERM");
  setTimeout(() => process.exit(pass ? 0 : 1), 1500);
})();