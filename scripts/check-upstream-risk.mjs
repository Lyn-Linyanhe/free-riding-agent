#!/usr/bin/env node
/**
 * 小浣熊额度窗口 + 并发闸门护栏（check-upstream-risk.mjs）
 *
 * ── 额度窗口机制（2026-12-10 用三天请求日志反推，见 gateway/upstream.js 注释）
 * 每个账号在窗口内打满 **50 次**调用后，第 51 次返回 429 / 200109
 * （「限制将在几小时后自动解除」）。引擎必须按「窗口内已派发次数」记账：
 * 打满的号从候选池剔除，请求分给别的号；全池打满就直接 503，不再制造 429。
 *
 * ── 并发闸门（2026-12-16）
 * 上游同账号并发约 5 个槽，超了返回短 429。引擎按账号限 4 个并发：
 * 占槽后才发请求，流式响应在 body 读完/取消/出错时才归还。
 *
 * 这个脚本锁住：
 *   ① 200109 文案能被识别（否则退化成普通 60 秒冷却）；
 *   ② 预算记账：差 1 次时不拦、正好打满时拦、窗口滚动后恢复；
 *   ③ 每账号并发闸门：容量、排队转交、超时放行、流式占槽与取消归还。
 *
 * ── 用法
 *   node scripts/check-upstream-risk.mjs [--verbose]
 * 退出码：0 = 通过；1 = 有 FAIL
 */

const VERBOSE = process.argv.includes("--verbose");

// 预算/闸门参数在模块加载时读环境变量，先设小值再动态 import。
process.env.FREELOAD_ACCOUNT_WINDOW_LIMIT = "3";
process.env.FREELOAD_SLOT_WAIT_SECONDS = "0.2"; // 排队 200ms 超时放行

const mod = await import("../gateway/upstream.js");
const {
  isRiskControl429, noteDispatch, recentDispatchCount, overAccountBudget,
  acquireAccountSlot, releaseAccountSlot, accountSlotCount, holdSlotUntilBodyDone,
} = mod;

const passes = [];
const fails = [];

async function check(name, fn) {
  try {
    await fn();
    passes.push(name);
    if (VERBOSE) console.log(`  ✓ ${name}`);
  } catch (err) {
    fails.push({ name, detail: err?.message || String(err) });
  }
}

function eq(actual, expected, hint = "") {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`期望 ${JSON.stringify(expected)}，实际 ${JSON.stringify(actual)}${hint ? "（" + hint + "）" : ""}`);
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

await check("风控 429 文案被识别（小浣熊 200109）", () => {
  const upstream = "检测到异常调用或非官方客户端访问，账号已临时限制使用，限制将在几小时后自动解除，期间不支持提前恢复 [200109]";
  eq(isRiskControl429(upstream), true);
  eq(isRiskControl429("200109"), true);
  eq(isRiskControl429("临时限制使用"), true);
});

await check("普通限流 / 额度文案不误判", () => {
  eq(isRiskControl429("上游限流，请稍后重试"), false);
  eq(isRiskControl429("触发 TPM 限制"), false);
  eq(isRiskControl429("您的额度已用完"), false, "额度文案仍应走 quota 分支");
  eq(isRiskControl429(""), false);
});

await check("预算：差 1 次不拦，正好打满才拦", () => {
  const now = Date.now();
  noteDispatch("acct-a", now);
  noteDispatch("acct-a", now);
  eq(overAccountBudget("acct-a", now + 1000), false, "2/3 仍可派发");
  noteDispatch("acct-a", now);
  eq(overAccountBudget("acct-a", now + 1000), true, "3/3 打满");
});

await check("预算按窗口滚动恢复，不按分钟", () => {
  const now = Date.now();
  eq(recentDispatchCount("acct-b", now), 0);
  noteDispatch("acct-b", now);
  noteDispatch("acct-b", now);
  noteDispatch("acct-b", now);
  eq(overAccountBudget("acct-b", now + 60_000), true, "1 分钟后仍然打满");
  // 窗口是 5 小时：4 小时后仍拦，5 小时后放行
  eq(overAccountBudget("acct-b", now + 4 * 3_600_000), true);
  eq(overAccountBudget("acct-b", now + 5 * 3_600_000 + 1), false);
  eq(recentDispatchCount("acct-b", now + 5 * 3_600_000 + 1), 0);
});

await check("并发闸门：默认容量 4，第 5 个排队，释放后转交", async () => {
  const releases = [];
  for (let i = 0; i < 4; i++) releases.push(await acquireAccountSlot("slot-a"));
  eq(accountSlotCount("slot-a"), 4);
  let got5 = false;
  const p5 = acquireAccountSlot("slot-a").then((release) => { got5 = true; return release; });
  await sleep(30);
  eq(got5, false, "第 5 个应排队");
  eq(accountSlotCount("slot-a"), 4);
  releaseAccountSlot("slot-a"); // 释放一个 → 直接转交给队首，计数不变
  const rel5 = await p5;
  eq(got5, true);
  eq(accountSlotCount("slot-a"), 4, "转交后计数不变");
  releases[1](); releases[2](); releases[3](); rel5();
  eq(accountSlotCount("slot-a"), 0);
});

await check("并发闸门：排队超时放行（不卡死客户端）", async () => {
  const releases = [];
  for (let i = 0; i < 4; i++) releases.push(await acquireAccountSlot("slot-b"));
  // 等待计时器是 unref 的（不拖住进程退出）；测试里用一个 interval 撑住事件循环
  const keepAlive = setInterval(() => {}, 1000);
  try {
    const rel5 = await acquireAccountSlot("slot-b"); // 200ms 超时后返回空释放
    eq(accountSlotCount("slot-b"), 4, "超时放行不改变计数");
    rel5();
  } finally {
    clearInterval(keepAlive);
  }
  eq(accountSlotCount("slot-b"), 4);
  for (const release of releases) release();
  eq(accountSlotCount("slot-b"), 0);
});

await check("并发闸门：流式响应在 body 读完前一直占槽", async () => {
  const release = await acquireAccountSlot("slot-c");
  let controller;
  const stream = new ReadableStream({ start(c) { controller = c; } });
  const held = holdSlotUntilBodyDone(new Response(stream, { status: 200 }), release);
  eq(accountSlotCount("slot-c"), 1);
  const reader = held.body.getReader();
  controller.enqueue(new TextEncoder().encode("a"));
  await reader.read();
  eq(accountSlotCount("slot-c"), 1, "读了一部分仍占槽");
  controller.close();
  await reader.read();
  await sleep(10);
  eq(accountSlotCount("slot-c"), 0, "EOF 后归还");
});

await check("并发闸门：响应取消即归还", async () => {
  const release = await acquireAccountSlot("slot-d");
  const stream = new ReadableStream({ pull() {} });
  const held = holdSlotUntilBodyDone(new Response(stream, { status: 200 }), release);
  eq(accountSlotCount("slot-d"), 1);
  await held.body.cancel();
  eq(accountSlotCount("slot-d"), 0);
});

if (fails.length === 0) {
  console.log(`小浣熊额度窗口/并发闸门护栏：${passes.length} 条断言全部通过`);
  process.exit(0);
}
console.error("小浣熊额度窗口/并发闸门护栏失败：");
for (const f of fails) console.error(`  ✗ ${f.name} —— ${f.detail}`);
process.exit(1);
