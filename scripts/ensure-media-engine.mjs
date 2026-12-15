/**
 * 确保生图引擎（xhx2api，7867）在监听——供 run-fra.bat 在拉起 FRA 前调用。
 *
 * ── 为什么不用 bat 里的 `netstat | findstr`（2026-12-10 实测）──────
 * 网关以无控制台方式拉起脚本（pythonw → `cmd /c run-fra.bat`）时，
 * 那条管道会卡住：实测 cmd 停在 `netstat -ano | findstr ...` 上两三分钟
 * 才继续，网关 30 秒健康检查直接超时，平台显示「启动失败」。
 * 在 node 里探端口没有控制台依赖：连不上/连得上都 800ms 内出结果。
 *
 * 退出码：
 *   0  已在监听，或已尝试拉起（拉起成功与否由后面的健康检查兜底）
 *   1  检查本身出错（不影响 FRA 启动，bat 里只告警）
 */
import net from "node:net";
import { spawn } from "node:child_process";
import { dirname } from "node:path";

const XHX2API = process.env.XHX2API_EXE
  || "E:\\fascinating\\xiaohuanxiong2api\\xhx2api.exe";
const CONFIG = process.env.XHX2API_CONFIG
  || "E:\\fascinating\\xiaohuanxiong2api\\config.json";
const PORT = Number(process.env.XHX2API_PORT || 7867);

// xhx2api 的 config 里 state_file / auth_dir / images.dir 全是相对路径
// （./data/state.json、./auths、./data/images），所以**必须**在它自己的目录
// 里启动。2026-12-13 踩过：spawn 不带 cwd 会继承本脚本的 cwd（free-riding-agent），
// 于是引擎读写的是 free-riding-agent/data/state.json —— 一个空池，
// 生图直接报「网关没有配置任何账号」。
const ENGINE_CWD = dirname(CONFIG);

function isOpen(port) {
  return new Promise((resolve) => {
    const socket = net.connect({ port, host: "127.0.0.1" });
    const done = (ok) => {
      socket.destroy();
      resolve(ok);
    };
    socket.setTimeout(800, () => done(false));
    socket.once("connect", () => done(true));
    socket.once("error", () => done(false));
  });
}

try {
  if (await isOpen(PORT)) {
    console.log(`[INFO] image engine xhx2api already listening on ${PORT}`);
  } else {
    console.log("[INFO] starting image engine xhx2api ...");
    const child = spawn(XHX2API, ["-config", CONFIG], {
      cwd: ENGINE_CWD,
      detached: true,
      stdio: "ignore",
      windowsHide: true,
    });
    child.unref();
  }
  process.exit(0);
} catch (err) {
  console.error(`[WARN] media engine check failed: ${err?.message || err}`);
  process.exit(1);
}
