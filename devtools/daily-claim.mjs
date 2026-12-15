// 小浣熊每日积分领取（多账号）
//
// 原理（2026-12-09 实测打通）：
//   上游每日积分改成了「显式领取 + 阿里云验证码」。验证码在**真实登录态**下
//   是「按住滑块拖到最右边」的简单滑块（没有拼图缺口），难点只在轨迹像不像人。
//   直接用 access_token 当 cookie 注入真浏览器 → 点「领取积分」→ 人类化拖动。
//
// 关键细节（都是踩过的坑）：
//   1) 必须点 <button> 元素本身。按坐标 mouse.click 会命中内层 SPAN，React
//      的 onClick 不触发，表现为「点了没反应、没有任何请求」。
//   2) 每个账号用**独立浏览器进程**。同一浏览器连跑多个号时，第 3 个起
//      验证码组件偶发不渲染（表现为「滑块未出现」）。
//   3) 首次访问要先同意附加服务条款（#agreement-consent 是个 button，
//      勾选前「登录」按钮 disabled）。
//   4) 拖动是概率性的：失败就整轮重来（最多 ATTEMPTS 次）。
//
// 用法:
//   FREELOAD_GATEWAY_HOME=<data目录> node devtools/daily-claim.mjs
//   ACC=8061923 ...   # 只跑某个号
import puppeteer from "puppeteer-core";
import { readAccounts, openOAuth, keyringKey, updateAccountLocked } from "../accounts/store.js";

const EDGE = process.env.CAPTCHA_CHROMIUM_PATH
  || "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const WANT = process.env.ACC || null;
const ATTEMPTS = Number(process.env.ATTEMPTS || 3);

/** 人类化拖动：预移动 + 长按 + 变速分段 + 过冲回正 + 释放前停顿
 *
 * ── 为什么要这么麻烦（2026-12-15 实测）────────────────────────────
 * 同一个验证码（「拖到最右边」的简单滑块），3 个号秒过、8062795 连试 3 轮
 * 全是 1000201。换成这套轨迹后一次通过 —— 上游对**风控分高的号**会严格
 * 校验拖动行为，匀速 + 全程一个步长的"机器手"会被判定为脚本。
 */
async function humanDrag(page, from, to) {
  const dist = to.x - from.x;
  // 先移到滑块左侧再贴上去，制造接近目标的自然减速
  await page.mouse.move(from.x - 20 - Math.random() * 40, from.y + (Math.random() - 0.5) * 8);
  await sleep(120 + Math.random() * 140);
  await page.mouse.move(from.x, from.y);
  await sleep(150 + Math.random() * 200);
  await page.mouse.down();
  await sleep(140 + Math.random() * 180);

  const steps = 45 + Math.floor(Math.random() * 20);
  let lastX = from.x, lastY = from.y;
  for (let i = 1; i <= steps; i++) {
    const t = i / steps;
    // 起步慢 → 中间匀速 → 末端收力（0.08 / 0.84 / 0.08 分段）
    const eased = t < 0.15 ? (t / 0.15) * 0.08
      : t > 0.85 ? 0.92 + ((t - 0.85) / 0.15) * 0.08
      : 0.08 + ((t - 0.15) / 0.7) * 0.84;
    const x = from.x + dist * eased + (Math.random() - 0.5) * 1.2;
    const y = from.y + Math.sin(t * Math.PI * 3) * (0.8 + Math.random()) + (Math.random() - 0.5) * 1;
    await page.mouse.move(x, y);
    lastX = x; lastY = y;
    await sleep(8 + Math.random() * 20);
  }
  // 过冲几像素再回正：人类松手前经常先越过一点
  await page.mouse.move(to.x + 3 + Math.random() * 3, lastY + (Math.random() - 0.5) * 2);
  await sleep(100 + Math.random() * 120);
  await page.mouse.move(to.x, lastY);
  await sleep(180 + Math.random() * 140);
  await page.mouse.up();
}

async function claimOne(a) {
  const cred = openOAuth(keyringKey(), a.oauth);
  const tok = cred.accessToken;
  const payload = JSON.parse(
    Buffer.from(tok.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"));

  const browser = await puppeteer.launch({
    executablePath: EDGE, headless: true,
    args: ["--no-sandbox", "--disable-blink-features=AutomationControlled", "--lang=zh-CN",
           "--enable-unsafe-swiftshader", "--no-first-run"],
    defaultViewport: { width: 1280, height: 900 }, protocolTimeout: 90000,
  });
  try {
    const page = await browser.newPage();
    await page.setCookie(
      { name: "xhx_token", value: tok, domain: ".xiaohuanxiong.com", path: "/" },
      { name: "raccoon_token", value: tok, domain: ".xiaohuanxiong.com", path: "/" },
      { name: "user_id", value: String(payload.sub || ""), domain: ".xiaohuanxiong.com", path: "/" });

    let claimResp = null, verifyCode = null;
    page.on("response", async (r) => {
      const u = r.url();
      if (u.includes("/points/v2/daily-claim")) {
        try { claimResp = { status: r.status(), body: (await r.text()).slice(0, 160) }; } catch {}
      }
      if (u.includes("captcha-open.aliyuncs.com") && u.includes("verify")) {
        try { verifyCode = (await r.json())?.Result?.VerifyCode; } catch {}
      }
    });

    await page.goto("https://xiaohuanxiong.com/work/home", { waitUntil: "networkidle2", timeout: 60000 });
    await sleep(2500);
    if (/agreement/.test(page.url())) {
      await page.click("#agreement-consent"); await sleep(500);
      const el = (await page.evaluateHandle(() =>
        Array.from(document.querySelectorAll("button")).find((x) => (x.textContent || "").trim() === "登录" && !x.disabled))).asElement();
      if (el) { await el.click(); await sleep(5000); }
    }

    for (let attempt = 1; attempt <= ATTEMPTS; attempt++) {
      claimResp = null; verifyCode = null;
      // 点击前先让指针在页面里自然活动几下（轨迹证据）
      for (let i = 0; i < 3; i++) {
        await page.mouse.move(300 + Math.random() * 600, 280 + Math.random() * 320);
        await sleep(80 + Math.random() * 160);
      }
      let clicked = false;
      for (const b of await page.$$("button")) {
        const t = await page.evaluate((el) => (el.textContent || "").trim(), b);
        if (t === "领取积分") { await b.click(); clicked = true; break; }
      }
      if (!clicked) {
        // 没有「领取积分」按钮有两种可能：今日已领 / 本号无资格（或凭据过期
        // 被踢回登录页）。页面里直接问上游拿 status，别让日志靠猜。
        const probe = await page.evaluate(async (bearer) => {
          try {
            // 网页端自己也是带 Authorization 调的（只带 cookie 会 401
            // AUTH_ACCESS_TOKEN_MISSING），这里照抄。
            const r = await fetch("/api/web/office/v3/setting_info", {
              credentials: "include",
              headers: { Authorization: "Bearer " + bearer },
            });
            const j = await r.json().catch(() => null);
            return { http: r.status, code: j?.code ?? null,
                     status: String(j?.data?.daily_point_claim?.status || "") };
          } catch { return { http: 0, code: null, status: "" }; }
        }, tok);
        if (probe.status === "claimed") return "claimed";
        if (probe.status) return `skip(${probe.status})`;
        // 200001 = AUTH_ACCESS_TOKEN_MISSING/失效：存库的 access_token 过期，
        // 需要引擎先刷新。报失败，不能含糊成「跳过」——否则定时任务天天
        // 绿着，实际一分没领。
        if (probe.http === 401 || probe.code === 200001) return "fail(凭据过期:需引擎刷新token)";
        return "skip";
      }

      let slider = null;
      for (let i = 0; i < 60; i++) {
        await sleep(250);
        slider = await page.evaluate(() => {
          const s = document.querySelector("#aliyunCaptcha-sliding-slider");
          const w = document.querySelector("#aliyunCaptcha-sliding-wrapper");
          if (!s || !w) return null;
          const sr = s.getBoundingClientRect(), wr = w.getBoundingClientRect();
          return { sx: sr.x, sy: sr.y, sw: sr.width, wx: wr.x, ww: wr.width };
        });
        if (slider) break;
      }
      if (!slider) continue;

      // 起点/终点在滑块内随机取点（0.35~0.65），避免每次都点正中心
      const fx = slider.sx + slider.sw * (0.35 + Math.random() * 0.3);
      const fy = slider.sy + slider.sw * (0.35 + Math.random() * 0.3);
      const tx = slider.wx + slider.ww - slider.sw * (0.35 + Math.random() * 0.3);
      await humanDrag(page, { x: fx, y: fy }, { x: tx, y: fy });

      for (let i = 0; i < 30; i++) {
        await sleep(500);
        if (claimResp) break;
      }
      if (claimResp && claimResp.status === 200) {
        const m = /"granted_points":(\d+)/.exec(claimResp.body);
        return "ok" + (m ? ` +${m[1]}` : "");
      }
      // 失败关掉弹窗重来
      await page.evaluate(() => document.querySelector("#aliyunCaptcha-btn-close")?.click());
      await sleep(1500);
      await page.reload({ waitUntil: "networkidle2" }).catch(() => {});
      await sleep(2000);
    }
    return "fail";
  } finally {
    try { await browser.close(); } catch {}
  }
}

const accounts = (await readAccounts()).filter(
  (x) => x.provider === "xiaohuanxiong" && (!WANT || (x.label || "").includes(WANT)));
const out = [];
// 东八区日期（网关的 checked_in 口径就是「东八区今天」）
const todayCST = () => new Date(Date.now() + 8 * 3_600_000).toISOString().slice(0, 10);

for (const a of accounts) {
  console.log("===", a.label, "===");
  try {
    const status = await claimOne(a);
    out.push([a.label, status]);
    // 领取成功（含「今日已领」）→ 回写 meta.lastCheckin。
    // 引擎自己不做领取（滑块只能在浏览器里过），所以这个字段只能由本脚本维护；
    // 网关的 FRA 适配层读它判断「今天领过没有」，不写就会一直显示未签到。
    if (status === "claimed" || status.startsWith("ok")) {
      try {
        await updateAccountLocked(a.id, (acc) => {
          acc.meta = { ...(acc.meta || {}), lastCheckin: todayCST() };
        });
      } catch { /* 回写失败不影响领取结果 */ }
    }
  } catch (e) {
    out.push([a.label, "err:" + (e && e.message)]);
  }
}
console.log("\n=== 汇总 ===");
for (const [label, st] of out) console.log(`  ${label}: ${st}`);

// 机器可读结果：网关的 checkin.command 解析这一行（RESULT_JSON 前缀，
// 必须单独整行——stdout 里其它内容是给人看的日志）。
const tally = { ok: 0, failed: 0, skipped: 0 };
const rows = [];
for (const [label, st] of out) {
  const skippedLike = st === "claimed" || st.startsWith("skip");
  const state = skippedLike ? "skipped" : st.startsWith("ok") ? "ok" : "failed";
  tally[state] += 1;
  rows.push({ label, status: st });
}
console.log("RESULT_JSON " + JSON.stringify({ ...tally, accounts: rows }));
process.exit(tally.failed > 0 ? 1 : 0);
