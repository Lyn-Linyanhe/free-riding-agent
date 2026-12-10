#!/usr/bin/env node
/**
 * 小浣熊额度窗口护栏（check-upstream-risk.mjs）
 *
 * ── 机制（2026-12-10 用三天请求日志反推，见 gateway/upstream.js 注释）
 * 每个账号在窗口内打满 **50 次**调用后，第 51 次返回 429 / 200109
 * （「限制将在几小时后自动解除」）。引擎必须按「窗口内已派发次数」记账：
 * 打满的号从候选池剔除，请求分给别的号；全池打满就直接 503，不再制造 429。
 *
 * 这个脚本锁住三件事，防止回归：
 *   ① 200109 文案能被识别（否则退化成普通 60 秒冷却）；
 *   ② 预算记账：差 1 次时不拦、正好打满时拦、窗口滚动后恢复；
 *   ③ 窗口边界按东八区对齐（00/05/10/15/20），跨天正确。
 *
 * ── 用法
 *   node scripts/check-upstream-risk.mjs [--verbose]
 * 退出码：0 = 通过；1 = 有 FAIL
 */

const VERBOSE = process.argv.includes("--verbose");

// 预算在模块加载时读环境变量，先设小值再动态 import。
process.env.FREELOAD_ACCOUNT_WINDOW_LIMIT = "3";

const mod = await import("../gateway/upstream.js");
const {
  isRiskControl429, noteDispatch, recentDispatchCount, overAccountBudget,
  quotaWindowEnd,
} = mod;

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
});

check("预算：差 1 次不拦，正好打满才拦", () => {
  const now = Date.now();
  noteDispatch("acct-a", now);
  noteDispatch("acct-a", now);
  eq(overAccountBudget("acct-a", now + 1000), false, "2/3 仍可派发");
  noteDispatch("acct-a", now);
  eq(overAccountBudget("acct-a", now + 1000), true, "3/3 打满");
});

check("预算按窗口滚动恢复，不按分钟", () => {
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

check("窗口边界按东八区 5 小时对齐（00/05/10/15/20）", () => {
  // 用 UTC 构造东八区时间点，避免依赖运行机器时区。
  const at = (h, m) => Date.UTC(2026, 11, 10, h - 8, m, 0);
  const show = (h, m) => new Date(quotaWindowEnd(at(h, m)) + 8 * 3_600_000)
    .toISOString().slice(11, 16);
  eq(show(10, 56), "15:00");
  eq(show(23, 48), "01:00");
  eq(show(4, 59), "05:00");
  eq(show(0, 0), "05:00");
  eq(quotaWindowEnd(at(4, 59)) - at(4, 59), 60_000);
});

if (fails.length === 0) {
  console.log(`小浣熊额度窗口护栏：${passes.length} 条断言全部通过`);
  process.exit(0);
}
console.error("小浣熊额度窗口护栏失败：");
for (const f of fails) console.error(`  ✗ ${f.name} —— ${f.detail}`);
process.exit(1);
