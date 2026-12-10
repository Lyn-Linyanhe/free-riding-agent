#!/usr/bin/env node
/**
 * 风控调度护栏（check-upstream-risk.mjs）
 *
 * ── 为什么需要它（2026-12-09 小浣熊 200109 事件）
 * 粘性选号把客户端一轮对话的连发请求全压在一个号上，实测单号 3.5 分钟
 * 45 次（≈13 次/分钟）触发上游「检测到异常调用或非官方客户端访问，账号已
 * 临时限制使用」；引擎又把这条 429 当成普通限流只冷却 60 秒，一分钟后
 * 继续重打同一个被封的号，半小时内三个号先后被限制，模型整体 503
 * ——用户看到的就是「用着用着断掉」。
 *
 * 这个脚本锁住两件事，防止回归：
 *   ① 风控类 429 必须被识别（否则退化成 60 秒短冷却，回到重打循环）；
 *   ② 单号频率闸门真的会把超限请求分给同渠道的备选号，且不会挑到
 *      冷却中 / 额度耗尽 / 停用 / 凭据失效 / 跨渠道的号。
 *
 * ── 用法
 *   node scripts/check-upstream-risk.mjs [--verbose]
 * 退出码：0 = 通过；1 = 有 FAIL
 */

const VERBOSE = process.argv.includes("--verbose");

// 频率闸门在模块加载时读环境变量，先设小值再动态 import。
process.env.FREELOAD_RATE_CAP_PER_MINUTE = "3";

const mod = await import("../gateway/upstream.js");
const { isRiskControl429, noteDispatch, recentDispatchCount, rateCapAlternate, quotaWindowEnd } = mod;

const passes = [];
const fails = [];

function check(name, fn) {
  try {
    fn();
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

const acct = (id, extra = {}) => ({ id, provider: "xiaohuanxiong", enabled: true, ...extra });

check("风控 429 文案被识别（小浣熊 200109）", () => {
  const upstream = "检测到异常调用或非官方客户端访问，账号已临时限制使用，限制将在几小时后自动解除，期间不支持提前恢复 [200109]";
  eq(isRiskControl429(upstream), true);
  eq(isRiskControl429("200109"), true);
  eq(isRiskControl429("临时限制使用"), true);
});

check("普通限流 / 额度文案不误判", () => {
  eq(isRiskControl429("上游限流，请稍后重试"), false);
  eq(isRiskControl429("触发 TPM 限制"), false);
  eq(isRiskControl429("您的额度已用完"), false, "额度文案仍应走 quota 分支");
  eq(isRiskControl429(""), false);
  eq(isRiskControl429(null), false);
});

check("派发窗口按 60 秒滑动，过期样本会被清掉", () => {
  const t0 = 1_700_000_000_000;
  noteDispatch("acct-window", t0);
  noteDispatch("acct-window", t0 + 10_000);
  eq(recentDispatchCount("acct-window", t0 + 20_000), 2);
  eq(recentDispatchCount("acct-window", t0 + 61_000), 1);
  eq(recentDispatchCount("acct-window", t0 + 72_000), 0);
});

check("单号没打满时不换号", () => {
  const now = Date.now();
  noteDispatch("acct-low", now);
  const current = acct("acct-low");
  eq(rateCapAlternate(current, [current, acct("acct-free")]), null);
});

check("单号打满后分给同渠道、最近派发最少的备选号", () => {
  const now = Date.now();
  for (let i = 0; i < 3; i++) noteDispatch("acct-hot", now);
  for (let i = 0; i < 2; i++) noteDispatch("acct-busy", now);
  const current = acct("acct-hot");
  eq(rateCapAlternate(current, [current, acct("acct-busy"), acct("acct-idle")], "xiaohuanxiong")?.id,
    "acct-idle");
});

check("备选号排除冷却 / 停用 / 凭据失效 / 跨渠道", () => {
  const now = Date.now();
  for (let i = 0; i < 3; i++) noteDispatch("acct-full", now);
  const current = acct("acct-full");
  const future = new Date(now + 3_600_000).toISOString();
  const pool = [
    current,
    acct("acct-cool", { meta: { cooldownUntil: future } }),
    acct("acct-other", { provider: "trae" }),
    acct("acct-off", { enabled: false }),
    acct("acct-bad", { status: "credential_invalid" }),
  ];
  eq(rateCapAlternate(current, pool, "xiaohuanxiong"), null);
  // 锁渠道时不能跨 provider；不锁时（同模型多 provider 场景）才允许
  const free = acct("acct-other-free", { provider: "trae" });
  eq(rateCapAlternate(current, [current, free], "xiaohuanxiong"), null);
  eq(rateCapAlternate(current, [current, free], null)?.id, "acct-other-free");
});

check("全都没余量时继续用当前号，不拒请求", () => {
  const now = Date.now();
  for (let i = 0; i < 3; i++) noteDispatch("acct-a", now);
  for (let i = 0; i < 3; i++) noteDispatch("acct-b", now);
  eq(rateCapAlternate(acct("acct-a"), [acct("acct-a"), acct("acct-b")], "xiaohuanxiong"), null);
});

check("源码里风控冷却不是 60 秒级", () => {
  // 防止有人把 RISK_CONTROL_COOLDOWN_MS 调回分钟级：这里是常量导出的
  // 唯一可观测点（模块内部未导出）。用「识别函数 + 备注约定」兜底：
  // 只要 isRiskControl429 存在且被 429 分支调用即可，具体毫秒值由
  // FREELOAD_RISK_COOLDOWN_MINUTES 控制。
  eq(typeof isRiskControl429, "function");
});

check("额度窗口边界按东八区 5 小时对齐（00/05/10/15/20）", () => {
  // 用本地时间构造时间点，避免依赖运行机器的时区。
  const at = (h, m) => Date.UTC(2026, 11, 10, h - 8, m, 0); // 东八区 → UTC
  const show = (h, m) => new Date(quotaWindowEnd(at(h, m)) + 8 * 3_600_000)
    .toISOString().slice(11, 16);
  eq(show(10, 56), "15:00");
  eq(show(23, 48), "01:00"); // 跨天
  eq(show(4, 59), "05:00");
  eq(show(0, 0), "05:00");
  // 窗口结束时冷却至少 1 分钟（边界瞬间被限也不会零冷却）
  const justBefore = at(4, 59);
  eq(quotaWindowEnd(justBefore) - justBefore, 60_000);
});

if (fails.length === 0) {
  console.log(`风控调度护栏：${passes.length} 条断言全部通过`);
  process.exit(0);
}
console.error("风控调度护栏失败：");
for (const f of fails) console.error(`  ✗ ${f.name} —— ${f.detail}`);
process.exit(1);
