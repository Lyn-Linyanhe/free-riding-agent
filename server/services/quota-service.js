import { randomUUID } from "node:crypto";
import { zcodeModels } from "../../models/catalog/zcode.js";
import { zcodeStartPlanModels } from "../../models/catalog/zcode-start-plan.js";
import { zcodeQuotaPlanModels } from "../../models/catalog/zcode-quota-plan.js";
import { readAccounts, openOAuth, keyringKey, commitRefreshedCredential, mergeAccountsMeta } from "../../accounts/store.js";
import { providerMeta, getProvider } from "../../accounts/providers.js";
import { isKeylessProvider } from "../../accounts/keyless.js";
import { queryUsage, queryCreditSummary } from "../../accounts/usage.js";
import { directFetch } from "../../net/direct-fetch.js";
import { jwtExpSeconds } from "../../util/token.js";
import { logWarn } from "../../gateway/logbuf.js";
import { cumulativeSpent } from "./usage-ledger.js";
import { recordCreditSnapshot } from "../../store/credit-daily-store.js";

/**
 * 积分 / 额度聚合：按 provider 调各自余额接口。
 * 任一账号失败只影响该行，不阻塞整页。
 */

const TIMEOUT_MS = 8000;

/**
 * 上游只报「当前余额」、需要靠消费流水累加出累计消耗的渠道。
 * 其余渠道上游直接给总额度与已用，无需翻流水。
 *
 * 小浣熊已改为 v2 收入明细的分笔发放/到期口径，不再让历史累计消耗
 * 覆盖「限时包 + 永久奖励」的主展示；因此当前没有需要流水分母的渠道。
 */
const LEDGER_FAMILIES = new Set();

/**
 * 保留两位小数。积分本身是两位精度，但 `total - used` 这类减法会产生
 * 浮点噪音（3700 - 2734.74 = 965.2600000000002），会把 17 位小数直接送到页面。
 * 在出口统一收口，前端与 API 都不再需要各自处理。
 */
function round2(n) {
  const v = Number(n);
  if (!Number.isFinite(v)) return 0;
  return Math.round(v * 100) / 100;
}

/**
 * 积分类额度的汇总行名（CodeBuddy 用它表示「所有包加总」）。
 * 有它在就代表已是全量口径，不再另挑主额度。
 */
const AGGREGATE_KEYS = ["Total Points"];

/**
 * 主额度名的挑选顺序：各渠道对「那个该被当成总积分」的额度项叫法不同，
 * 按语义优先挑「可用 / 剩余 / 总额度」，最后回落到第一个有 total 的项。
 */
const PRIMARY_PREFERENCE = ["可用积分", "剩余积分", "积分额度", "套餐额度", "余额", "套餐积分", "赠送积分", "基础包积分", "按需付费积分"];

/**
 * 与主额度**相加**的项（Qoder 的附加额度是额外买量）。
 * 其余多窗口额度（OpenCode 的 Rolling/Weekly/Monthly、小浣熊的每日/每月）
 * 是同一份额度的不同观察窗口，不能相加，只取主项。
 */
const ADDITIVE_KEYS = ["附加额度"];

/**
 * 额度窗口的**统一中文命名**（2026-11-17）。
 *
 * ── 为什么要归一
 *   同一个「时间窗口」概念，各渠道解析器各起了一套名字，页面上并排出现：
 *     Ollama      → "Session" / "Weekly"      （英文，且与其它渠道不同构）
 *     OpenCode    → "Rolling" / "Weekly" / "Monthly"
 *     OpenDesign  → "5 小时窗口" / "7 天窗口"   （数字与单位之间带空格）
 *     KimiCode    → "5小时窗口" / "周限额"      （无空格，且周叫「限额」）
 *     ZCode       → "5小时窗口" / "周限额"
 *     CommandCode → "5小时窗口" / "周窗口"
 *   用户提出「能不能统一点都用中文」。所以这里定义唯一一套命名，
 *   所有解析器都从这里取标签，不再各写各的字面量。
 *
 * ── 命名规则（按窗口长度，不按渠道）
 *   ≤ 1 天  → 「N 小时窗口」
 *   7 天左右 → 「周窗口」
 *   30 天左右 → 「月窗口」
 *   其它     → 「N 天窗口」
 *   数字与「小时/天」之间**留空格**（与 OpenDesign 一致，视觉更清爽）。
 */
export const WINDOW_LABELS = {
  fiveHour: "5 小时窗口",
  weekly: "周窗口",
  monthly: "月窗口",
};

/** 按秒数取窗口标准名；识别不了时退回「N 小时窗口」/「窗口 N」。 */
export function windowLabelBySeconds(secs, fallbackIndex = 0) {
  const n = Number(secs);
  if (!Number.isFinite(n) || n <= 0) return `窗口 ${fallbackIndex + 1}`;
  const hours = n / 3600;
  if (hours <= 1.05) return "1 小时窗口";
  if (hours <= 24.05) return `${Math.round(hours)} 小时窗口`;
  const days = n / 86400;
  if (days >= 6.5 && days <= 7.5) return WINDOW_LABELS.weekly;
  if (days >= 27 && days <= 31) return WINDOW_LABELS.monthly;
  return `${Math.round(days)} 天窗口`;
}

/**
 * 主窗口的挑选规则（2026-11-17 用户口径）。
 *
 * ── 为什么不是「最紧窗口」
 *   原来的实现一律取「剩余比例最小的窗口」当主数字。对 ZCode 这类
 *   **5 小时窗口是真正的限速闸门**的渠道是对的，但对用户报的这个场景就不对了：
 *
 *     Ollama 5 小时窗口 剩 2.11%（马上要刷新）／周窗口 剩 61.02%
 *     → 主数字显示 2%，用户以为「额度快没了」，其实周额度还很宽裕，
 *       5 小时窗口两小时后自动刷回来。用户原话：
 *       「剩余额度应该拿周额度的进度条 不是五小时的」。
 *
 * ── 规则
 *   有周窗口 → 主口径 = 周窗口（它才是「这一周还能用多少」的真实答案）。
 *   没周窗口 → 退到最紧窗口（保持 ZCode 之类的原行为不变）。
 *
 *   两个数字都会出现在页面上（windows 数组），所以「5 小时窗口剩 2%」
 *   不会丢，只是不再霸占主进度条。
 */
function pickPrimaryWindow(windows, tightest) {
  if (!Array.isArray(windows) || windows.length === 0) return tightest;
  const weekly = windows.find((w) => canonicalWindowLabel(w.name) === WINDOW_LABELS.weekly);
  return weekly || tightest;
}
/**
 * 把历史/异构的窗口名映射到统一命名。
 * 解析器已经把英文名写进 quotas 的（Ollama 的 Session/Weekly、
 * OpenCode 的 Rolling/Weekly/Monthly），在汇总前过一次这里即可，
 * 不必回改每个解析器（它们可能被单独引用）。
 */
const LEGACY_WINDOW_ALIASES = new Map([
  ["Session", WINDOW_LABELS.fiveHour],
  ["session", WINDOW_LABELS.fiveHour],
  ["5小时窗口", WINDOW_LABELS.fiveHour],
  ["5 小时窗口", WINDOW_LABELS.fiveHour],
  ["Weekly", WINDOW_LABELS.weekly],
  ["weekly", WINDOW_LABELS.weekly],
  ["周限额", WINDOW_LABELS.weekly],
  ["周窗口", WINDOW_LABELS.weekly],
  ["7 天窗口", WINDOW_LABELS.weekly],
  ["7天窗口", WINDOW_LABELS.weekly],
  ["Monthly", WINDOW_LABELS.monthly],
  ["monthly", WINDOW_LABELS.monthly],
  ["月限额", WINDOW_LABELS.monthly],
  ["30 天窗口", WINDOW_LABELS.monthly],
  ["Rolling", "滚动窗口"],
]);

/** 取窗口的标准中文名（非窗口类额度名原样返回）。 */
export function canonicalWindowLabel(name) {
  const key = String(name || "").trim();
  return LEGACY_WINDOW_ALIASES.get(key) || key;
}

/** 该标签是否属于「时间窗口」类（用于窗口型渠道的判定与展示）。 */
export function isWindowLabel(name) {
  const key = String(name || "").trim();
  if (LEGACY_WINDOW_ALIASES.has(key)) return true;
  return /窗口|周限额|周窗口|滚动/.test(key);
}

/** 窗口的「宽窄」排序键：小的排前面（5 小时 → 周 → 月）。识别不了给 Infinity。 */
export function windowRank(name) {
  const key = canonicalWindowLabel(name);
  const hours = /^(\d+)\s*小时窗口$/.exec(key);
  if (hours) return Number(hours[1]);
  if (key === WINDOW_LABELS.weekly) return 24 * 7;
  if (key === WINDOW_LABELS.monthly) return 24 * 30;
  const days = /^(\d+)\s*天窗口$/.exec(key);
  if (days) return Number(days[1]) * 24;
  if (key === "滚动窗口") return 1;
  return Infinity;
}

/**
 * 多行需要**全部相加**的渠道：每一行是独立发放的额度批次，总量就是求和。
 *
 * 与「多窗口」互斥（见 WINDOWED_FAMILIES）：这里的行不是同一份额度的多个
 * 观察窗口，而是真的多份可用额度 —— 少算一行就会把余额报小。
 *
 *   codebuddy      Monthly（补量包）+ Bonus Pack 1..N 各是独立额度。
 *                  实测 12 个账号：各包的 total/used 求和得到的 remaining
 *                  与上游顶层 TotalCredits **逐分相等**（2251.53 = 6604 - 4352.47），
 *                  所以这批行才是权威口径。
 *                  注意排除 AGGREGATE_KEYS 里的 "Total Points" —— 它的 total
 *                  字段存的是**剩余**（见 accounts/usage.js 的 P0 注释），
 *                  既不能加进分母，也不能当分子（加进去就恒 100%，
 *                  正是用户看到的「额度显示异常、两边都一样数字」）。
 *   trae          每月登录赠送 / 老用户福利 / 签到奖励 … 各是自己的一包
 *                 （实测 500 全用光 + 1000 用掉 800 → 真实剩余 200，
 *                   旧口径只取主行得 0，页面显示「剩余 0」）
 *   xiaohuanxiong 限时积分 + 永久积分 是两份独立额度
 *                 （实测限时 0 + 永久 764 → 真实剩余 764，旧口径显示 0）
 *
 * 为什么不按行名判断「是不是批次」：trae 的「每月登录赠送」含「每月」、
 * codebuddy 的「Monthly」是补量包刷新周期 —— 用正则会把它们误判成窗口。
 * 显式白名单是唯一不会误伤的做法。
 */
const SUM_ALL_FAMILIES = new Set(["codebuddy", "trae", "xiaohuanxiong", "lobsterai", "stepcode"]);

/**
 * 多行是**同一份额度的时间窗口**的渠道：绝不加总，剩余比例取最紧的那个。
 *
 * zcode 的 `5小时窗口(28000)` 与 `周限额(140000)` 数量级都不同，加起来毫无意义；
 * 旧口径只取主行（5小时窗口 0/28000）→ 页面恒显 100%，
 * 而周限额其实已经用掉 3273（剩 97.66%）。用户看到的就是「额度显示异常」。
 *
 * 其余渠道（kimiwork / kimicode / ollama / opendesign / antigravity / opencode）
 * 的上行都是 `percent: true`，已由 percentRows 的最紧窗口逻辑覆盖，
 * 列在这里只是为了将来它们改回数值型时仍然正确。
 *
 * ★ 2026-11-24：amazonquick 加入（月度配额 + 会话配额是两个窗口，不是两份额度）。
 *   参考实现 client.go:550-587 的 ParseQuota 就是这两个字段，语义明确是
 *   「同一份额度的月度上限与会话上限」，加总等于把一个月额度和一次会话额度
 *   加在一起，毫无意义。
 */
const WINDOWED_FAMILIES = new Set(["zcode", "kimiwork", "kimicode", "ollama", "opendesign", "antigravity", "opencode", "amazonquick"]);

/**
 * 从 quota 表里取「当前余额」。
 *
 * 只报余额的渠道（Loomy / CatPaw / MiniMax / AutoClaw / KukuAI）会把余额塞进
 * `{ used: 0, total: 余额 }` 这种形状，所以 total 就是余额。优先读明示的
 * `balance` 字段（新代码会填），回落才用 total —— 不能反过来，否则
 * 「每日配额」渠道会把配额当余额。
 */
function loadBalanceFrom(quotas) {
  const entries = Object.values(quotas || {}).filter((q) => q && !q.percent);
  const explicit = entries.find((q) => Number.isFinite(Number(q.balance)));
  if (explicit) return Number(explicit.balance);
  // 只有 used=0 的行才能当「纯余额」读；used>0 说明是真额度窗口，不是余额
  const balanceOnly = entries.find((q) => !Number(q.used));
  if (balanceOnly) return Number(balanceOnly.total);
  return entries.reduce((sum, q) => sum + (Number(q.total) || 0), 0);
}

/**
 * 哪些渠道的上游**真的提供总额度**（可算比例）。
 *
 * 其余渠道上游只返回「当前余额」，我们把余额塞进 total 只是为了让卡片能画进度条，
 * 这个 total 不能当分母：计入后分母虚高、已用恒 0，比例完全失真
 * （实测 12 个账号里 8 个属于此类，合计 11094 分污染了汇总）。
 *
 * 用显式白名单而不是猜额度项名字：minimax 恰好复用了「剩余积分」这个名字，
 * 但它的 op_credit_summary 只有 total_remaining_amount，没有总额度。
 */
const PROVIDERS_WITH_TRUE_TOTAL = new Set([
  "codebuddy",   // Total Points（含 Monthly/Bonus 汇总）
  "trae",        // limit + used 都由上游给出
  "zcode",       // balances[].total_units / used_units
  "qoder",       // 套餐额度 + 附加额度
  "codearts",    // package_credit_amount / package_credit_used / remain
  "officeace",   // officeace_points sku_value / used_value
  "ollama",      // included.allowance_usd / balance_usd
  "commandcode", // monthlyCredits + monthlyCreditsGranted（上游直接给总额度）
  "opendesign",  // 额度按百分比展示（coding-plan-usage 的 used/limit 换算），有真分母
  "xiaohuanxiong", // 限时包 + 永久奖励都是「发放总量 / 已用」，真分母
  "doubao",      // 活动赠送额度：上游给 total_amount + used（实测 2242 / 13）
  "dumate",      // totalPoints + usedPoints（实测 15400 / 3.9）
  "amazonquick", // monthly/session 的 used + limit 都由上游 profile/usage 给出（真分母）
  "mimo",        // Token Plan：/v1/platform/token_plan 给出 total_credits / used_credits（真分母）
  // StepCode（阶跃）：/usage 的 credit_buckets 直接给 total + remaining（真分母）；
  // 活动额度（ListMyCreditGrants）同样是上游给的发放总量 / 剩余。
  "stepcode",
]);

/**
 * Amazon Quick 额度 → 面板额度结构（纯函数，便于单测）。
 *
 * ── 来源
 *   参考实现 quick2api internal/quick/client.go:550-587 ParseQuota，真实样本在
 *   client_test.go:26-46：monthly{used:42,limit:600,percent:7,resets_at:...}、
 *   session{used:100,limit:100,percent:100,resets_at:...,resume_in_minutes:18}、
 *   subscription{subscription_type:"FREE_TRIAL", free_trial_metadata:{status:"ACTIVE"}}。
 *
 * ── 窗口行
 *   月度配额 → 「月窗口」（WINDOW_LABELS.monthly，与其它渠道同名的那个）
 *   会话配额 → 「会话窗口」——**刻意不用「5 小时窗口」**：Quick 的 session 是一段
 *     受限的会话配额（用满后要等 resume_in_minutes），不是固定 5 小时节奏窗口；
 *     套上「5 小时窗口」会让用户以为是按时间滚动的限速闸门。
 *   两行都按 percent 轴输出（percent: true）：上游给的是百分比 + used/limit，
 *   与 KimiCode / Ollama 同一形态，走 summarizeQuota 的窗口口径。
 *   若上游**没给 limit 或 percent**（缺字段），该行**不出**（任务要求：不许造 0）。
 *
 * ── 套餐/试用说明
 *   subscription.subscription_type + free_trial_metadata.status 拼成一句 note；
 *   两者都没有就不出 note。
 *
 * @param {{monthly:object|null, session:object|null, subscription:object|null}|null} parsed
 * @returns {{plan:string, credits:null, quotas:object, quotaUnit:string, note?:string}}
 */
export function buildQuickQuotaResult(parsed) {
  const quotas = {};
  const monthly = parsed?.monthly || null;
  const session = parsed?.session || null;
  const subscription = parsed?.subscription || null;

  if (monthly && monthly.has.limit && monthly.limit > 0) {
    const used = Math.max(0, Math.min(monthly.used, monthly.limit));
    quotas[WINDOW_LABELS.monthly] = {
      used: round2((used / monthly.limit) * 100),
      total: 100,
      percent: true,
      resetAt: monthly.resetsAt > 0 ? new Date(monthly.resetsAt * 1000).toISOString() : null,
      // 原始数值一并带上：面板要显示「42 / 600」这类绝对数时不必再换算
      raw: { used: monthly.used, limit: monthly.limit, percent: monthly.percent },
    };
  }
  if (session && session.has.limit && session.limit > 0) {
    const used = Math.max(0, Math.min(session.used, session.limit));
    quotas["会话窗口"] = {
      used: round2((used / session.limit) * 100),
      total: 100,
      percent: true,
      resetAt: session.resetsAt > 0 ? new Date(session.resetsAt * 1000).toISOString() : null,
      ...(session.resumeInMinutes > 0 ? { resumeInMinutes: session.resumeInMinutes } : {}),
      raw: { used: session.used, limit: session.limit, percent: session.percent },
    };
  }

  const notes = [];
  if (subscription?.subscriptionType) notes.push(`订阅：${subscription.subscriptionType}`);
  if (subscription?.trialStatus) notes.push(`试用状态：${subscription.trialStatus}`);
  if (session?.resumeInMinutes > 0) notes.push(`会话额度用尽后约 ${session.resumeInMinutes} 分钟恢复`);

  return {
    plan: subscription?.subscriptionType || "Amazon Quick",
    // 百分比制渠道没有绝对积分数（与 KimiCode / Ollama 同口径）
    credits: null,
    quotas,
    quotaUnit: "%",
    ...(notes.length ? { note: notes.join("；") } : {}),
  };
}

/**
 * OpenDesign 用量 → 面板额度结构（纯函数，便于单测）。
 *
 * 实测 /billing/coding-plan-usage 返回：
 *   { tier: "go", eligible: true, windows: [{ durationSeconds, usedCredits,
 *     limitCredits, remainingCredits, resetsAt }] }
 * 18000s = 5 小时窗口，604800s = 7 天窗口；数值是字符串，统一转数字。
 * 钱包余额（wallet/balance 的 balanceUsd）作为 credits 回退。
 */
export function buildOpenDesignQuotas(data = {}) {
  const quotas = {};
  const addWindow = (label, w) => {
    if (!w || typeof w !== "object") return;
    const total = Number(w.total ?? w.limit);
    const used = Number(w.used ?? w.consumed);
    // OpenDesign 是**百分比口径**（额度按比例展示，不是积分制）：
    // 上游给的是 usedCredits/limitCredits 之类的绝对数，但面板按百分比更直观，
    // 用户明确要求用百分比轴（percent: true → 只画比例条，不显示"1/50000"）。
    if (Number.isFinite(total) && total > 0 && Number.isFinite(used)) {
      const percent = Math.max(0, Math.min(100, (used / total) * 100));
      quotas[label] = { used: Math.round(percent * 10) / 10, total: 100, percent: true, resetAt: w.resetAt || null };
      return;
    }
    // 官方建议形状已经是 used_percent（issue #8674）
    const percent = Number(w.percent ?? w.usedPercent ?? w.used_percent);
    if (Number.isFinite(percent)) {
      quotas[label] = { used: Math.round(Math.max(0, Math.min(100, percent)) * 10) / 10, total: 100, percent: true, resetAt: w.resetAt || null };
    }
  };
  addWindow(WINDOW_LABELS.fiveHour, data.fiveHour);
  addWindow(WINDOW_LABELS.weekly, data.sevenDay);
  if (Array.isArray(data.windows)) {
    data.windows.forEach((w, index) => {
      // 实测窗口只给 durationSeconds，按它命名；上游给了 label/name 则优先。
      // ★ 2026-11-17：命名统一走 windowLabelBySeconds（见 WINDOW_LABELS 注释），
      //   原来这里写死 "5 小时窗口" / "7 天窗口"，与 KimiCode 的「5小时窗口/周限额」
      //   并存 —— 同一概念两套写法。
      const secs = Number(w?.durationSeconds);
      const byDuration = Number.isFinite(secs) && secs > 0 ? windowLabelBySeconds(secs, index) : "";
      const base = String(w?.label || w?.name || w?.window || w?.kind || byDuration || `窗口 ${index + 1}`);
      // 重名不覆盖：后者加序号后缀
      let label = base;
      let dup = 2;
      while (quotas[label]) label = `${base} (${dup++})`;
      addWindow(label, w);
    });
  }
  return {
    quotas,
    // 有窗口时严格置 null：百分比条与美元余额并排会让人误读单位（审计第 9 轮 #3）。
    // 余额信息已由调用方写进 note。
    credits: Object.keys(quotas).length > 0 ? null : (data.remainingUsd ?? data.walletBalanceUsd ?? null),
  };
}

/**
 * 「每日配额」渠道：上游每天把额度刷到一个固定值，用完当天归零、次日重置。
 *
 * 这些渠道**没有「剩余 / 总额度」的概念**，真实口径是「今天的配额用了多少」：
 *   dailyQuota = 每日发放量（固定）
 *   dailyUsed  = 今天已消耗
 *   remaining  = 今天还能用多少
 *
 * 把它们塞进「余额 / 累计」口径会得到完全错误的结论：
 *   · Loomy 每天 5000，当天用完 → balance=0，旧代码拿「累计消耗 68 万」当分母，
 *     于是卡片显示「剩余 0 / 共 682275 → 0%」，看起来像账号废了；
 *   · MiniMax / AutoClaw / CatPaw / KukuAI 只报余额，旧代码把余额当分母，
 *     分母跟着余额一起变小、used 恒为 0，进度条**永远是 100%**。
 */
const DAILY_QUOTA_FAMILIES = new Map([
  // Loomy：客户端每天登录把「每日赠送积分」刷回 5000（accounts/tasks.js 已记录该事实）
  ["loomy", { quota: 5000, label: "每日积分" }],
]);

/**
 * 已知**非积分**的额度单位（2026-11-20，积分消耗统计的单位闸门）。
 *
 * ── 为什么是黑名单而不是白名单
 *   绝大多数渠道的 `summary.unit` 是 undefined（它们本来就算积分）。
 *   若要求 unit === "积分" 会把全部主流渠道挡在门外，功能等于没做。
 *   而设了 unit 的渠道目前只有 ollama（"USD"）。
 *   新单位若不在集合里会按积分处理 —— 方向是「宁可多记一个渠道」，
 *   因为漏记只是少一行，而把 USD / 词元错记成积分会让整张饼图失去意义。
 *
 * ── 维护约定：新增渠道若 result.quotaUnit 不是积分，必须加到这里。
 *   · "广告赞助"（2026-11-24）：Capy 免费模型由广告赞助，pricing 三项全 0，
 *     上游**没有**额度接口。它没有任何「余额」可算，绝不能以积分名义进饼图。
 */
const NON_CREDIT_UNITS = new Set(["USD", "usd", "词元", "tokens", "token", "%", "广告赞助"]);

/**
 * 把某渠道的 quotas 归成一个统一口径的「剩余积分」，供前后端共用。
 *
 * 为什么必须归一：`credits` 字段此前语义在各 provider 里各不相同
 * （CodeBuddy 给的是**总额度**、BigModel 直接信上游 remaining、其余是 total-used），
 * 于是同名的「积分」在同一页里出现几个互不相等的值；而且 BigModel 上游给的
 * remaining 与它自己的 total-used 并不一致（实测 23168 vs 8110），
 * 数字和旁边的进度条因此自相矛盾。
 *
 * 统一规则（数字与进度条必然同源，不会再打架）：
 *   remaining = total - used   ← 始终自己算，不信上游 remaining
 *   total = 主额度 total（附加额度累加）
 *
 * 另外标记 `hasTrueTotal`：只有分母确实是「总额度」时才为 true。
 * 仅有余额的渠道（loomy/catpaw/minimax/小浣熊/opencode）为 false，
 * 汇总时必须把它们排除在比例之外，只作为「余额」单独展示。
 *
 * @param {object} quotas 形如 { 名称: { used, total, resetAt } }
 *        行可带 `percent:true`（上游只给百分比，total 恒 100：kimiwork 窗口 /
 *        accio / antigravity / opencode）——它们是**百分比轴**，绝不与积分轴相加。
 * @returns {{remaining:number, total:number, used:number, hasTotal:boolean,
 *            hasTrueTotal:boolean, primaryName:string|null,
 *            percentMode:boolean, remainPct:number|null}}
 *   percentMode=true 时 remaining/used 是「剩余百分比 / 已用百分比」，不是积分数。
 *   remainPct = 双轴合并后的「最紧剩余比例」（0~100），前端统一进度条直接用。
 */
export function summarizeQuota(quotas, family = null, totalsOverride = null) {
  // ── 每日配额渠道（Loomy）：先按固定日额算，余额只作辅助信息 ──────────
  // 必须在 totalsOverride 之前处理：Loomy 的 override 来自「累计消耗」，
  // 那个分母是历史总额，跟「今天还能用多少」完全不是一回事。
  const daily = family ? DAILY_QUOTA_FAMILIES.get(family) : null;
  if (daily) {
    const balance = round2(Math.max(0, Number(loadBalanceFrom(quotas)) || 0));
    const quota = round2(daily.quota);
    const remaining = round2(Math.min(balance, quota));
    const used = round2(Math.max(0, quota - remaining));
    return {
      remaining,
      total: quota,
      used,
      hasTotal: true,
      hasTrueTotal: true, // 每日配额是真分母（固定值，不随余额变化）
      primaryName: daily.label,
      percentMode: false,
      remainPct: quota > 0 ? round2((remaining / quota) * 100) : null,
      dailyQuota: { quota, balance, label: daily.label },
    };
  }
  // 有外部给定的「余额 + 累计消耗」口径时直接采用（小浣熊）：
  // 上游不给总额度，靠流水累加才能得出真实分母。
  if (totalsOverride && Number(totalsOverride.spent) > 0) {
    const remaining = round2(Math.max(0, Number(totalsOverride.remaining) || 0));
    const spent = round2(Math.max(0, Number(totalsOverride.spent) || 0));
    const total = round2(remaining + spent);
    return {
      remaining,
      total,
      used: spent,
      hasTotal: true,
      hasTrueTotal: true, // 分母由「余额 + 累计消耗」推出，是真实的总额度
      primaryName: "累计消耗",
      percentMode: false,
      remainPct: total > 0 ? round2((remaining / total) * 100) : null,
    };
  }
  const entries = Object.entries(quotas || {}).filter(([, v]) => {
    if (v?.percent) return true; // 百分比轴行恒有 total=100，used=0 也参与
    // 余额为 0 也是**有效读数**：上游接口通了、就是 0 分。
    // 排除它会让页面误报「上游未提供余额接口」（AutoClaw 用完即触发），
    // 两者是完全不同的结论：一个是「这个渠道不支持查余额」，一个是「查到了，是 0」。
    // 注意用 `!= null` 而不是 Number.isFinite(Number(...))：Number(null) === 0 会误判。
    if (v?.balance != null && Number.isFinite(Number(v.balance))) return true;
    return Number(v?.total) > 0;
  });
  if (entries.length === 0) {
    return { remaining: 0, total: 0, used: 0, hasTotal: false, hasTrueTotal: false, primaryName: null, percentMode: false, remainPct: null };
  }

  const numericRows = entries.filter(([, v]) => !v?.percent);
  const percentRows = entries.filter(([, v]) => v?.percent);
  // 百分比轴的绑定窗口：剩余比例取所有窗口的最小值（最紧的约束说了算）
  const bindingPct = (rows) => {
    let pct = null;
    for (const [, v] of rows) {
      const total = Number(v.total) || 100;
      const used = Math.min(Math.max(0, Number(v.used) || 0), total);
      const remain = ((total - used) / total) * 100;
      pct = pct === null ? remain : Math.min(pct, remain);
    }
    return pct === null ? null : round2(pct);
  };

  // ── 纯百分比渠道：无积分数，只有比例 ────────────────────────────────
  if (numericRows.length === 0) {
    // ★ 2026-11-17：**多窗口的百分比渠道也要走窗口口径**。
    //   此前这里对任何纯百分比渠道都直接 `primaryName = percentRows[0][0]`、
    //   `remaining = bindingPct(...)`（最紧窗口）。于是同一类型的三个渠道：
    //     Ollama      2 行 → primaryName "Session"（5 小时窗口，剩 2.11%）
    //     OpenDesign  2 行 → primaryName "5 小时窗口"（剩 0%，7 天窗口已用尽却不作主）
    //     KimiCode    2 行 → primaryName "5小时窗口"
    //   用户看到「本质同一种计费方式，额度页却三种样子」。
    //   现在：≥2 个窗口时统一按 WINDOWED 口径 —— 主数字取**最紧窗口**（真实闸门），
    //   并额外带 windows 数组让前端列出全部窗口；单窗口渠道行为不变。
    const remainPctAll = bindingPct(percentRows) ?? 0;
    const windows = percentRows.map(([name, v]) => {
      const total = Number(v.total) || 100;
      const used = Math.min(Math.max(0, Number(v.used) || 0), total);
      return {
        name: canonicalWindowLabel(name),
        rawName: name,
        remaining: round2(total - used),
        total: round2(total),
        used: round2(used),
        resetAt: v.resetAt || null,
      };
    });
    // 主窗口：先按窗口宽窄排序（5 小时 → 周 → 月），再取剩余比例最小的那个。
    // 为什么不是纯「最小比例」：比例相同的极罕见，但窗口长度是稳定的排序键，
    // 让「5 小时窗口 / 周窗口」永远以同一顺序出现。
    const sorted = [...windows].sort((a, b) => windowRank(a.rawName) - windowRank(b.rawName));
    const tightest = windows.reduce(
      (worst, row) => (row.remaining / (row.total || 100) < worst.remaining / (worst.total || 100) ? row : worst),
      windows[0],
    );
    // ★ 主口径优先取周窗口（见 pickPrimaryWindow 注释）；剩余比例仍是「最紧窗口」，
    //   因为 remainPct 的语义是「还有多少余量可用」，取最紧才对得起这个判断。
    const primary = pickPrimaryWindow(windows, tightest);
    const primaryPct = Number.isFinite(Number(primary?.remaining)) ? Number(primary.remaining) : remainPctAll;
    return {
      remaining: round2(primaryPct),
      total: 100,
      used: round2(100 - primaryPct),
      hasTotal: true,
      hasTrueTotal: true, // 分母是 100%，真实的百分比轴
      primaryName: canonicalWindowLabel(primary?.name ?? percentRows[0][0]),
      percentMode: true,
      // remainPct 保持「最紧窗口」语义（决定是否告警/是否跳过该账号）
      remainPct: remainPctAll,
      ...(windows.length > 1
        ? { windows: sorted, primaryWindow: canonicalWindowLabel(primary?.name ?? "") }
        : {}),
      // ★ 两个字段都给：primaryName 是通用口径（数值/百分比渠道都有），
      //   primaryWindow 是窗口型专用。前端统一读 primaryWindow || primaryName，
      //   少一个字段就会出现「这个渠道没标主口径」的差集（实测 OpenDesign 漏标）。
      ...(windows.length > 1 ? {} : { primaryWindow: canonicalWindowLabel(primary?.name ?? "") }),
    };
  }

  const aggregate = numericRows.find(([name]) => AGGREGATE_KEYS.includes(name));
  const primary =
    aggregate ||
    PRIMARY_PREFERENCE.map((name) => numericRows.find(([n]) => n === name)).find(Boolean) ||
    numericRows[0];

  const toNumbers = ([name, q]) => {
    const total = round2(Number(q?.total) || 0);
    const used = round2(Math.min(Math.max(0, Number(q?.used) || 0), total));
    // 自己算 remaining：上游的 remaining 常与 total-used 对不上（实测 23168 vs 8110）。
    // round2 收口浮点噪音（3700-2734.74 会得到 965.2600000000002），
    // 否则这种 17 位小数会直接出现在页面上。
    return { name, total, used, remaining: round2(Math.max(0, total - used)) };
  };

  const main = toNumbers(primary);
  const additive = numericRows
    .filter(([name]) => name !== main.name && ADDITIVE_KEYS.includes(name))
    .map(toNumbers);

  // ── 批次型渠道：numericRows 的每一行都是独立发放的额度，必须全部相加 ──
  // 与 additive 的区别：additive 是「主额度之外的额外买量」（Qoder），
  // 这里连主行一起全加 —— 因为根本没有「主行」这回事，行与行地位相同。
  if (family && SUM_ALL_FAMILIES.has(family)) {
    // 排除聚合行：它的 total 是「剩余」（余额语义），加进分母会把总和算小、
    // 加进分子会让剩余恒等于总量。其余行才是逐笔额度。
    const packRows = numericRows.filter(([name]) => !AGGREGATE_KEYS.includes(name));
    const all = (packRows.length > 0 ? packRows : numericRows).map(toNumbers);
    const sumTotal = round2(all.reduce((sum, x) => sum + x.total, 0));
    const sumUsed = round2(all.reduce((sum, x) => sum + x.used, 0));
    const sumRemain = round2(all.reduce((sum, x) => sum + x.remaining, 0));
    const hasTrueTotal = PROVIDERS_WITH_TRUE_TOTAL.has(family);
    const numericPct = sumTotal > 0 ? (sumRemain / sumTotal) * 100 : null;
    const percentPct = bindingPct(percentRows);
    const bindList = (hasTrueTotal ? [numericPct, percentPct] : [percentPct])
      .filter((v) => v !== null && v !== undefined);
    return {
      remaining: sumRemain,
      total: sumTotal,
      used: sumUsed,
      hasTotal: true,
      hasTrueTotal,
      balanceOnly: !hasTrueTotal && all.length > 0,
      // 多行同权时 primaryName 没有单一含义 —— 如实标成「合计」，
      // 让前端不去暗示「这是某一项的余额」。
      primaryName: "合计",
      percentMode: false,
      remainPct: bindList.length ? round2(Math.min(...bindList)) : null,
      summedRows: all.length,
    };
  }

  // ── 窗口型渠道：多行是同一份额度的时间窗口，剩余取最紧的那个 ──
  // 旧口径只取主行（zcode 的 5 小时窗口 0/28000）→ 页面恒 100%，
  // 而真正该看的是更紧的周限额窗口。这里把「最紧窗口」当主数字。
  //
  // ★ 2026-11-17：标签归一到 WINDOW_LABELS（「5 小时窗口 / 周窗口 / 月窗口」），
  //   windows 按窗口宽窄排序后再输出 —— 三个窗口型渠道并排时结构完全一致。
  if (family && WINDOWED_FAMILIES.has(family) && numericRows.length > 1) {
    const all = numericRows.map((row) => {
      const t = toNumbers(row);
      const resetAt = row[1]?.resetAt || null;
      return { ...t, name: canonicalWindowLabel(t.name), rawName: row[0], resetAt };
    });
    const tightest = all.reduce((worst, row) => {
      const pct = row.total > 0 ? row.remaining / row.total : 1;
      const worstPct = worst.total > 0 ? worst.remaining / worst.total : 1;
      return pct < worstPct ? row : worst;
    }, all[0]);
    // ★ 主口径优先周窗口（Ollama/OpenDesign/KimiCode/ZCode 都有周窗口）
    const primary = pickPrimaryWindow(all, tightest);
    const hasTrueTotal = PROVIDERS_WITH_TRUE_TOTAL.has(family);
    const numericPct = primary.total > 0 ? (primary.remaining / primary.total) * 100 : null;
    const percentPct = bindingPct(percentRows);
    const bindList = (hasTrueTotal ? [numericPct, percentPct] : [percentPct])
      .filter((v) => v !== null && v !== undefined);
    const windows = [...all]
      .sort((a, b) => windowRank(a.rawName) - windowRank(b.rawName))
      .map((row) => ({
        name: row.name,
        remaining: row.remaining,
        total: row.total,
        used: row.used,
        resetAt: row.resetAt,
      }));
    // 「最紧窗口」仍用于 remainPct（告警/选号闸门），主数字用周窗口
    const tightestPct = tightest.total > 0 ? (tightest.remaining / tightest.total) * 100 : null;
    const gateList = (hasTrueTotal ? [tightestPct, percentPct] : [percentPct])
      .filter((v) => v !== null && v !== undefined);
    return {
      remaining: primary.remaining,
      total: primary.total,
      used: primary.used,
      hasTotal: true,
      hasTrueTotal,
      balanceOnly: false,
      primaryName: primary.name,
      percentMode: false,
      remainPct: gateList.length ? round2(Math.min(...gateList)) : null,
      // 让前端知道还有别的窗口（否则用户以为只有这一个额度）
      windows,
      // 主数字是不是「周窗口」：用户要求额度页的主数字优先反映周窗口
      //   （Ollama 的 5 小时窗口常常只剩 2%，而真正决定「还能不能用一天」的是周窗口）。
      primaryWindow: primary.name,
    };
  }

  const total = round2(main.total + additive.reduce((sum, x) => sum + x.total, 0));
  const used = round2(main.used + additive.reduce((sum, x) => sum + x.used, 0));
  const hasTrueTotal = family == null ? true : PROVIDERS_WITH_TRUE_TOTAL.has(family);
  // 双轴合并的绑定比例：积分轴自己的剩余比例，与百分比轴窗口取更紧的一个
  const numericPct = total > 0 ? ((total - used) / total) * 100 : null;
  const percentPct = bindingPct(percentRows);
  const bindList = (hasTrueTotal ? [numericPct, percentPct] : [percentPct])
    .filter((v) => v !== null && v !== undefined);
  const remainPct = bindList.length ? round2(Math.min(...bindList)) : null;
  return {
    remaining: round2(Math.max(0, total - used)),
    total,
    used,
    // hasTotal 表示「这个数字是不是剩余量」；余额型渠道仍是（剩余 = 余额）。
    hasTotal: true,
    // 分母是否为「真总额度」。仅余额渠道（余额被塞进 total）为 false，
    // 汇总卡片必须排除它们，否则分母虚高、已用恒 0，比例失真。
    // 传入 family 时用显式白名单判定；未传（老调用/单测）时沿用「有 total 即算」。
    hasTrueTotal,
    // 只有余额、没有分母的渠道：remaining/used 仍是有效余额，但**不能画比例**。
    // 旧实现给出 remainPct=100、used=0，前端进度条就永远是满格（用户反馈
    // 「进度条好像永远都是百分百」）。这里把比例置空，让调用方退化成分行数字。
    balanceOnly: !hasTrueTotal && numericRows.length > 0,
    primaryName: main.name,
    percentMode: false,
    remainPct,
  };
}

/**
 * 额度查询前先续期的渠道（access_token 是短命 JWT，过期后查询必失败）。
 *
 * kimiwork / kimicode：access token 是**十几分钟寿命**的 JWT（线上实测
 *   `life=0.3h`）。过期后查额度只会得到「套餐显示 0 / 报错」（0365 账号的表象），
 *   查询前先用 refresh_token 续一把。kimicode 是审查 P2-7 补上的：它与 kimiwork
 *   是同一套短命 JWT，维护任务的提前量节流（5 分钟）可能刚好跳过它，此时额度页
 *   就会带着一枚已死的 token 打一次上游。
 * autoclaw-cn / autoclaw-global：24 小时 JWT，过期后余额接口回「用户未登录，请重新登录」。
 * minimax：12 小时 token，过期后查额度回 `status_code=1004` / `HTTP 401`。
 *
 * 只收这五个：其余渠道的「查询前刷新」会带来未评估的副作用（一次性
 * refresh_token 被提前消费、上游炸药桶），本批不做扩大。
 */
export const PRE_REFRESH_QUOTA_PROVIDERS = new Set(["kimiwork", "kimicode", "autoclaw-cn", "autoclaw-global", "minimax"]);

/**
 * 判据里「库中 expiresAt 之外还要看 JWT exp」的渠道。
 *
 * AutoClaw 历史上按渠道常量落了 28 天/7 天，库里的到期时间比 token 真实寿命
 * （24h）晚得多 —— 只看它就不会续期，额度查询必然撞「用户未登录」。
 * kimiwork 不在此列：它的判据必须与改动前逐字一致（只看库中 expiresAt），
 * 本批不改变它的触发时机。
 *
 * kimicode（P2-7 一并加入）：它与 kimiwork 同为短命 JWT，而**存量账号**库里
 * 记的到期可能是旧版本按更长寿命写的；只看库里值会让「token 已死、库里还没到」
 * 的账号跳过预续期。新续期落库的值本身已是 JWT 口径，所以这一条只影响存量。
 */
const JWT_EXPIRY_GATED_PROVIDERS = new Set(["autoclaw-cn", "autoclaw-global", "kimicode"]);

/** 该账号的 access token 在额度查询前是否已过期（按渠道口径判定）。 */
function quotaTokenExpired(provider, oauth) {
  // 同一次判定里只取一次「现在」，避免两次 Date.now() 跨过边界导致口径闪烁。
  const now = Date.now();
  const stored = oauth?.expiresAt ? new Date(oauth.expiresAt).getTime() : NaN;
  if (Number.isFinite(stored) && stored <= now) return true;
  if (!JWT_EXPIRY_GATED_PROVIDERS.has(provider)) return false;
  const jwtExp = jwtExpSeconds(oauth?.accessToken);
  return jwtExp > 0 && jwtExp * 1000 <= now;
}

/**
 * 纯判据：这次查额度之前是否该先续期（`getToken` 的决策点，导出供测试）。
 *
 * 三个条件同时成立：渠道在 `PRE_REFRESH_QUOTA_PROVIDERS`、token 已过期
 * （库中 expiresAt，或该渠道额外认的 JWT exp）、手里有 refresh token。
 */
export function shouldPreRefreshQuotaToken(provider, oauth) {
  if (!PRE_REFRESH_QUOTA_PROVIDERS.has(provider)) return false;
  if (!oauth?.refreshToken) return false;
  return quotaTokenExpired(provider, oauth);
}

async function getToken(account) {
  const oauth = openOAuth(keyringKey(), account.oauth);
  let token = oauth.accessToken || null;
  // ── 查询前续期：这些渠道的 access_token 是短命 JWT ─────────────
  // kimiwork / kimicode：十几分钟寿命的 JWT（线上实测 life=0.3h）；过期后查额度
  //   只会得到「套餐显示 0 / 报错」（0365 账号的表象），查询前先用 refresh_token 续一把。
  // autoclaw-cn / autoclaw-global：24 小时 JWT；过期后上游直接回
  //   「用户未登录，请重新登录」——额度页整块报错，但聊天路径有 401 强刷兜底，
  //   所以只有额度页中招（2026-11 用户报的就是这个）。
  // 判据用 quotaTokenExpired：kimiwork 维持原口径（只看库中 expiresAt），
  // AutoClaw / kimicode 额外认 JWT exp（库里记的值可能比 token 真实寿命长）。
  if (shouldPreRefreshQuotaToken(account.provider, oauth)) {
    const { refreshToken: doRefresh, refreshMeta } = await import("../../accounts/refresh.js");
    try {
      const refreshed = await doRefresh(account.provider, oauth.refreshToken, undefined, refreshMeta(account, oauth.accessToken));
      if (refreshed) {
        // ★ 2026-12-04（批 A 审查 P2-2）：只带 metaPatch 的续期结果（StepCode 的
        // 账号会话刷新）没有新模型 key —— 不能把 token 置成 undefined。
        //
        // ★ 2026-12-05（批 C §1-12）：这里必须是**唯一**的赋值点。批 A 曾在
        // 下方另留一行 `if (!token) token = oauth.accessToken` 兜底，两行各自
        // 充分 → 单行变异无法观测（MY-6 / T-M2b 全绿）。现在删掉那行兜底：token
        // 初值已经是 oauth.accessToken，续期无新 key 时保持原值即可，行为与兜底
        // 等价，而这一行成为唯一决策点（由 stepcode-quota-result.test.js §4 钉住：
        // 临期 + 续期只回 metaPatch 时，发往 /usage 的 Authorization 必须是原模型 key）。
        if (refreshed.accessToken) token = refreshed.accessToken;
        // 回写：查询路径顺手续期，让下次查询继续可用。oauth 与 metaPatch 一起落
        // （CodeArts 等渠道的凭据块在 meta 里，只写 oauth 会留旧 refresh token）。
        // 走锁内读改写的 commitRefreshedCredential：这里手里的是查询开始时的
        // 账号快照，锁外 writeAccounts 会把并发续期刚落盘的新 token 覆盖回去。
        await commitRefreshedCredential(account.id, refreshed);
      }
    } catch { /* 续期失败不影响本次查询（原 token 打一次试试） */ }
  }
  return token;
}

async function withTimeout(fn, ms = TIMEOUT_MS) {
  try {
    return await Promise.race([
      fn(),
      new Promise((_, reject) => setTimeout(() => reject(new Error("查询超时")), ms)),
    ]);
  } catch (err) {
    throw new Error(err.message || String(err));
  }
}

/**
 * 带预算的等待：超过 ms 就抛「套餐限额查询超时」。
 *
 * 与 withTimeout 的区别：这里是**内层**预算（MiniMax 的 ② 请求），
 * 到点必须落进 minimaxQuota 自己的 catch 做降级，而不是让外层
 * withTimeout(TIMEOUT_MS) 把整次查询判死（那样积分行也会一起丢）。
 * 同时兼容不认 AbortSignal 的 fetch 实现（测试桩 / 中继覆盖），所以用 race 兜底。
 */
async function withBudget(fn, ms) {
  let timer = null;
  try {
    return await Promise.race([
      fn(),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("套餐限额查询超时")), ms);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function codebuddyQuota(account, token) {
  // ── 先取聚合视图（2026-11-04）──────────────────────────────────
  // `get-user-resource` 是逐笔额度包（单账号 15+ 条，各带独立到期），
  // 折成一行后总数几乎不动 —— 用户每天签到 +100 却"看不到积分"。
  // summary 端点给的是客户端顶部那个口径：Packages 聚合 + CreditGroups
  // 按来源分组（benefit 组 = 签到/任务奖励）。失败则回退旧口径。
  let summary = null;
  try {
    const { loginFetchByRelayId } = await import("../../net/login-scope.js");
    // 与文件里其它用量查询同一套中继解析（账号 relayId → relayFetch）
    const fetchFn = await loginFetchByRelayId(account.relayId);
    summary = await queryCreditSummary(account.provider, token, { fetchFn });
    // 失败要留痕：这个端点是新加的，旧中继实例的白名单可能没放行
    // www.codebuddy.cn / www.codebuddy.ai，表现为 400 invalid target。
    // 不打日志的话用户只会看到「积分数字没变」，无从判断是新实例问题。
    if (!summary?.ok) {
      logWarn("quota", `积分汇总不可用（${account.provider}）：${summary?.reason || "unknown"} ${summary?.message || ""}`.trim());
    }
  } catch (err) {
    // 走到这里是编程错误（模块加载失败等），不是上游网络问题
    logWarn("quota", `积分汇总查询异常（${account.provider}）：${err?.message || err}`);
    summary = null;
  }

  const result = await queryUsage(account.provider, token);
  if (!result.ok) {
    // 用量端点失败但积分拿到了：仍然返回积分，别让整体失败
    if (summary?.ok) {
      return {
        plan: summary.plan,
        credits: summary.credits,
        quotas: { "Total Points": { used: 0, total: summary.credits, resetAt: null, credits: true } },
        creditGroups: summary.groups,
        creditPackages: summary.packages,
      };
    }
    throw new Error(result.message || "用量查询失败");
  }

  const quotas = { ...(result.quotas || {}) };
  // 用量端点里的 Total Points 是逐包折行，口径与 summary 不同；
  // 有 summary 时用 summary，避免两个数字互相矛盾。
  if (summary?.ok) {
    // ── used 必须为 0（2026-11-04 审计 P0）──────────────────────
    // summary.credits = 上游顶层 `TotalCredits`，它是**剩余**合计
    // （实测 3813.19 = 两个包的 CycleRemainCapacity 之和），不是总额度。
    // 而 summarizeQuota 会算 `remaining = total - used`：
    //   · 这里若填各包 used 的最大值（2740.81），剩余会被算成 1072.38
    //   · 填求和（2740.81，单包时相同）也一样错
    // 所以这个聚合行走「余额语义」：total 即剩余，used 恒 0。
    // 真实已用量在 creditPackages / creditGroups 各自带 used，不受影响。
    quotas["Total Points"] = {
      used: 0,
      total: summary.credits,
      resetAt: null,
      // 标记：这是聚合口径，前端据此显示「剩余 X」而不是进度条
      credits: true,
    };
  }
  const total = quotas["Total Points"] || null;
  return {
    plan: summary?.ok ? summary.plan : (result.plan || "CodeBuddy"),
    credits: summary?.ok ? summary.credits : (total?.total ?? null),
    quotas,
    // CreditGroups 让用户看到「今天签到那 100 分进了平台奖励组」
    ...(summary?.ok ? { creditGroups: summary.groups, creditPackages: summary.packages, isPaid: summary.isPaid } : {}),
  };
}

/**
 * MiniMax 套餐限额接口（2026-12-03 实测，官方桌面端 v3.1.22 的「用量」弹层口径）。
 *
 * 官方客户端把额度拆成两处：
 *   ① get_membership_info         → 套餐身份（has_token_plan / token_plan_tier）+ 积分余额
 *   ② token_plan/remains_percent  → 5 小时窗口 / 周窗口的已用百分比
 * ② 只在有套餐时调用（官方客户端同口径：无套餐时根本不发这个请求），
 * 且必须带两个同名 JWT 头（Authorization: Bearer + token），否则上游 401。
 */
const MINIMAX_REMAINS_URL = "https://www.minimaxi.com/backend/account/token_plan/remains_percent?business=Agent&device_platform=desktop";

/** "2%" / " 12.5% " / 2 → 数字；解析不了（含空白串 "   " / " % "）返回 null（不臆造 0）。 */
function minimaxPercentValue(raw) {
  if (raw == null) return null;
  if (typeof raw === "number") {
    return Number.isFinite(raw) ? round2(Math.min(100, Math.max(0, raw))) : null;
  }
  const text = String(raw).trim().replace(/%\s*$/, "").trim();
  if (!text) return null;
  const numeric = Number(text);
  if (!Number.isFinite(numeric)) return null;
  return round2(Math.min(100, Math.max(0, numeric)));
}

/**
 * 窗口结束时间 → ISO；缺失 / 0 / 非法 → null。
 *
 * 复用 quotaResetMs：上游历史版本给过秒级时间戳（如 1796326171），
 * 只认毫秒会把 2026 年渲染成 1970 年；该函数已实现「<1e11 视为秒」+ 字符串时间戳。
 */
function minimaxWindowResetAt(raw) {
  const ms = quotaResetMs(raw);
  return ms == null ? null : new Date(ms).toISOString();
}

/** 积分金额（上游给字符串，可能带千分位逗号）→ number；缺失 / 空白返回 null。 */
function minimaxAmount(raw) {
  if (raw == null) return null;
  const text = String(raw).trim().replace(/,/g, "");
  if (!text) return null;
  const numeric = Number(text);
  return Number.isFinite(numeric) ? numeric : null;
}

/** 千分位（整数分组 + 最多两位小数，与额度页 fmtNumber 同文法）。 */
function formatMiniMaxAmount(value) {
  const n = round2(value);
  const [integer, fraction] = String(n).split(".");
  return integer.replace(/\B(?=(\d{3})+(?!\d))/g, ",") + (fraction ? `.${fraction}` : "");
}

/**
 * 从 model_remains 里挑官方展示的那条：
 *   general 优先；没有 general 时取第一条非 video（video 是视频生成模型的额度，不是文本套餐窗口）。
 * 返回 null 表示没有可用的行（调用方按「② 失败」降级）。
 */
function pickMiniMaxRemains(json) {
  const rows = Array.isArray(json?.model_remains)
    ? json.model_remains.filter((row) => row && typeof row === "object")
    : [];
  if (rows.length === 0) return null;
  const general = rows.find((row) => String(row.model_name || "").trim() === "general");
  if (general) return general;
  return rows.find((row) => !/video/i.test(String(row.model_name || ""))) || null;
}

/** 单个窗口行；status === 3 是官方「不限量」（used 归 0 并给出 note）。 */
function buildMiniMaxWindowRow(remaining, usedKey, statusKey, resetAt) {
  if (Number(remaining?.[statusKey]) === 3) {
    return { used: 0, total: 100, percent: true, resetAt, note: "不限量" };
  }
  const used = minimaxPercentValue(remaining?.[usedKey]);
  if (used == null) return null;
  return { used, total: 100, percent: true, resetAt };
}

export async function minimaxQuota(account, token, opts = {}) {
  // ① 的超时仍用外层预算（慢网下正常请求不能被砍）；
  // ② 的预算从 ① 结束后算，保证两者之和永远在外层 withTimeout(TIMEOUT_MS) 内。
  const startedAt = Date.now();
  const fetchFn = opts.fetchFn
    || (account?.relayId ? await (await import("../../net/login-scope.js")).loginFetchByRelayId(account.relayId) : null)
    || directFetch;
  const res = await fetchFn("https://agent.minimax.cn/matrix/api/v1/commerce/get_membership_info", {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json" },
    body: "{}",
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const json = await res.json().catch(() => null);
  if (!res.ok) throw new Error(`MiniMax HTTP ${res.status}`);
  // ① 的响应体必须是一个对象；上游偶发回空体 / HTML 时不能当成「无套餐、余额 0」。
  if (!json || typeof json !== "object") throw new Error("MiniMax 返回无效 JSON");
  // 官方接口把业务错误放在 base_resp.status_code（1004 = invalid token）。
  // 只看 HTTP 200 会把死 token 显示成「无套餐 + 余额 0」——必须显式失败。
  // 历史/测试响应可能不带 base_resp：缺字段保持兼容，带了就必须是 0。
  // Number(...) 归一：上游若回字符串 "0" 不能判失败（与 ② 同口径）。
  const baseResp = json.base_resp;
  if (baseResp && baseResp.status_code !== undefined && Number(baseResp.status_code) !== 0) {
    const msg = String(baseResp.status_msg || "").trim();
    throw new Error(`MiniMax status_code=${baseResp.status_code}${msg ? ` ${msg}` : ""}`);
  }
  const summary = json.op_credit_summary || {};
  // 上游积分字段可能是带千分位的字符串（"17,400"）；与 purchased/free 同一解析器。
  const total = minimaxAmount(summary.total_remaining_amount) ?? minimaxAmount(json.total_remains_credit) ?? 0;
  // 官方判定是否持有套餐：has_token_plan 或 token_plan_tier 任一真值。
  const hasTokenPlan = Boolean(json.has_token_plan || json.token_plan_tier);
  const tier = String(json.token_plan_tier || "").trim();
  // 到期时间优先 token_plan_expires_at（官方桌面端显示的套餐到期），回落 expires_at；
  // token_plan_expires_at 可能是 0 / "" / null（无套餐或被上游清空），这些都不能
  // 盖掉 expires_at —— 否则套餐到期整行消失。保持秒/毫秒自适应（上游历史版本给过秒级）。
  const planExpiry = Number(json.token_plan_expires_at);
  const expiryRaw = Number.isFinite(planExpiry) && planExpiry > 0 ? planExpiry : json.expires_at;
  const expiresAtMs = Number(expiryRaw) || 0;
  const resetAt = expiresAtMs > 0 ? new Date(expiresAtMs < 1e12 ? expiresAtMs * 1000 : expiresAtMs).toISOString() : null;
  // 积分行备注：有套餐显示「购买 X / 赠送 Y」（两个字段都在才写）；
  // 无套餐不再写行级 note —— 额度卡头部 plan 已经显示「无套餐」，行级再写一遍
  // 会让额度卡上头尾各出现一次（审查 P1-1）。
  const purchased = minimaxAmount(summary.purchased_remaining_amount);
  const free = minimaxAmount(summary.free_remaining_amount);
  const creditNote = hasTokenPlan && purchased != null && free != null
    ? `购买 ${formatMiniMaxAmount(purchased)} / 赠送 ${formatMiniMaxAmount(free)}`
    : null;

  let windowRows = null;
  let windowError = null;
  if (hasTokenPlan) {
    const elapsed = Date.now() - startedAt;
    // 留 600ms 余量给外层 withTimeout 的收尾与 Promise 调度。
    const remainBudgetMs = Math.min(3500, TIMEOUT_MS - elapsed - 600);
    if (remainBudgetMs <= 200) {
      // ① 已经消耗了绝大部分预算：再发 ② 只会在外层超时后整次抛「查询超时」，
      // 那样连积分行都会丢。直接降级，保留积分 + 套餐身份。
      windowError = "剩余预算不足，已跳过套餐限额查询";
      logWarn("quota", `MiniMax 套餐限额查询失败（不影响积分）：${windowError}`);
    } else {
      // 单测可传 opts.remainsTimeoutMs 把 ② 的窗口缩短，确定性触发「② 超时降级」；
      // 外部调用方仍按 (account, token) 兼容，默认走动态预算。
      const overrideMs = Number(opts.remainsTimeoutMs);
      const budgetMs = Number.isFinite(overrideMs) && overrideMs > 0
        ? Math.min(remainBudgetMs, overrideMs)
        : remainBudgetMs;
      try {
        // 双保险：fetch 尊重 AbortSignal（真实上游），同时用 race 兜住整段 ②
        // （连接 + 响应体读取 + 解析）—— 任何一步挂住都必须在外层超时前落进
        // catch 做降级，不能把整次查询拖成「查询超时」。
        windowRows = await withBudget(async () => {
          const remainsRes = await fetchFn(MINIMAX_REMAINS_URL, {
            headers: {
              Authorization: `Bearer ${token}`,
              // 上游要求两个头都带（同名 JWT）；只带一个会 401（官方客户端实测）。
              token,
              Accept: "application/json",
            },
            signal: AbortSignal.timeout(budgetMs),
          });
          const remainsJson = await remainsRes.json().catch(() => null);
          if (!remainsRes.ok) throw new Error(`HTTP ${remainsRes.status}`);
          // 与 ① 同口径：base_resp 存在且带 status_code 才检查（Number 归一，
          // 上游回字符串 "0" 不能判失败）；整体缺失但 model_remains 有效 → 接受。
          const statusCode = remainsJson?.base_resp?.status_code;
          if (statusCode !== undefined && Number(statusCode) !== 0) {
            const msg = String(remainsJson?.base_resp?.status_msg || "").trim();
            throw new Error(`status_code=${statusCode}${msg ? ` ${msg}` : ""}`);
          }
          const remaining = pickMiniMaxRemains(remainsJson);
          if (!remaining) throw new Error("上游未返回可用的 model_remains（为空或仅有 video）");
          const fiveHour = buildMiniMaxWindowRow(
            remaining,
            "current_interval_used_percent",
            "current_interval_status",
            minimaxWindowResetAt(remaining.end_time),
          );
          const weekly = buildMiniMaxWindowRow(
            remaining,
            "current_weekly_used_percent",
            "current_weekly_status",
            minimaxWindowResetAt(remaining.weekly_end_time),
          );
          if (!fiveHour && !weekly) throw new Error("上游未返回可识别的窗口百分比");
          return { fiveHour, weekly };
        // race 比 AbortSignal 晚 250ms：真实 fetch 尊重 signal 时会先抛
        // undici 的 TimeoutError，这里只兜「不认 signal 的桩 / 中继实现」。
        }, budgetMs + 250);
      } catch (err) {
        // ② 只是补充信息：失败不能让整次额度查询报错，降级为「积分行 + 缺窗口」并如实记 note。
        //
        // ★ 文案归一（2026-12-04 二修）：真实 fetch 尊重 AbortSignal，生产路径
        //   的 race 冠军是 undici 的 `TimeoutError: The operation was aborted due to
        //   timeout`，不是 withBudget 的中文文案 —— 不归一的话用户看到英文异常，
        //   代码里的「套餐限额查询超时」永远不可见。只在中英文超时/中止族上归一，
        //   其余（HTTP 500 / status_code=1004 / 结构异常）保留原文，不掩盖上游原因。
        const raw = err?.message || String(err);
        windowError = /abort|timeout|timed out/i.test(raw) || err?.name === "TimeoutError"
          ? "套餐限额查询超时"
          : raw;
        logWarn("quota", `MiniMax 套餐限额查询失败（不影响积分）：${windowError}`);
      }
    }
  }

  // 上游只有 total_remaining_amount（当前余额），没有「总额度」字段。
  // 余额到 0 也要如实展示成「0 分」，不能当成查不到（见 summarizeQuota 的 balance 判定）。
  //
  // ② 失败时的降级说明同时写进行级 note（行级 note 有渲染通道：
  // quotas.js 的 sourceNotes → qcard__src）；顶层 note 供 API 消费者与
  // balanceKind 的失败识别用。两处同源，用户与接口看到的是同一句话。
  const windowFailureNote = windowError ? `套餐限额查询失败：${windowError}` : null;
  const creditRowNote = [creditNote, windowFailureNote].filter(Boolean).join("；");
  const quotas = {
    剩余积分: { used: 0, total, balance: total, resetAt, ...(creditRowNote ? { note: creditRowNote } : {}) },
  };
  if (hasTokenPlan && windowRows) {
    if (windowRows.fiveHour) quotas[WINDOW_LABELS.fiveHour] = windowRows.fiveHour;
    if (windowRows.weekly) quotas[WINDOW_LABELS.weekly] = windowRows.weekly;
  }
  return {
    // 有套餐显示档位名（实测 token_plan_tier = "Build"）；无套餐必须显式标记，
    // 不能沿用旧的 plan_name 回落（那会让无套餐账号看起来像有套餐）。
    plan: hasTokenPlan
      ? (tier || String(json?.plan_name || "").trim() || String(json?.membership_name || "").trim() || "MiniMax")
      : "无套餐",
    credits: total,
    quotas,
    ...(windowFailureNote ? { note: windowFailureNote } : {}),
  };
}

async function catpawQuota(account, token) {
  const res = await directFetch("https://catx.nocode.cn/api/gateway/credit/balance", {
    headers: { "X-Auth-Token": token, Accept: "application/json" },
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const json = await res.json().catch(() => null);
  if (!res.ok) throw new Error(`CatPaw HTTP ${res.status}`);
  const credits = Number(json?.data?.availableCredits ?? json?.availableCredits) || 0;
  return {
    plan: "CatPaw",
    credits,
    quotas: {
      // balance 明示「这是余额」：0 分也是有效读数（上游有 nextRefreshTime 表明会重置）
      可用积分: { used: 0, total: credits, balance: credits, resetAt: null },
    },
  };
}

async function loomyQuota(account, token) {
  const res = await directFetch(
    "https://loomyad.xunfei.cn/api/v1/points/records?record_type=all&page_no=1&page_size=1",
    {
      headers: {
        Authorization: `Bearer ${token}`,
        token,
        "loomy-version": "0.9.38",
        Accept: "application/json",
      },
      signal: AbortSignal.timeout(TIMEOUT_MS),
    }
  );
  const json = await res.json().catch(() => null);
  if (!res.ok) throw new Error(`Loomy HTTP ${res.status}`);
  const data = json?.data || {};
  const available = Number(data.availableBalance ?? data.balance) || 0;
  const dailyQuota = DAILY_QUOTA_FAMILIES.get("loomy").quota;
  // 每日配额渠道的口径：分母固定是「每日发放量」，余额只是当天没用完的部分。
  // 上游 0 点（dailyCycleDate）刷新，所以「余额」天然 ≤ 日额，不需要额外裁剪，
  // 但旧账号刷出历史累计时可能超过日额，这里按 min 收口。
  const remaining = Math.min(available, dailyQuota);
  return {
    plan: "Loomy",
    credits: remaining,
    quotas: {
      // balance 字段明示「这是余额」，让 summarizeQuota 不必靠猜测形状
      "每日积分": { used: 0, total: remaining, balance: remaining, resetAt: null },
      ...(data.dailyBalance != null
        ? { "今日发放": { used: 0, total: Number(data.dailyBalance) || 0, resetAt: null } }
        : {}),
    },
  };
}

export function bigmodelLimitLabel(item) {
  const unit = Number(item?.unit);
  const number = Number(item?.number);
  if (unit === 3 && number === 5) return "5小时窗口";
  if (unit === 6 && number === 1) return "周限额";
  const type = String(item?.type || "");
  return type === "TOKENS_LIMIT"
    ? "提示次数"
    : type === "TIME_LIMIT"
      ? "使用时长"
      : type === "CREDIT_LIMIT"
        ? "积分额度"
        : (type || "额度");
}

function bigmodelSubscriptionEnd(valid) {
  const text = String(valid || "").trim();
  if (!text) return null;
  const parts = text.match(/\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}/g);
  const end = parts?.at(-1) || text;
  const ms = Date.parse(end.replace(" ", "T"));
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}

function bigmodelSubscriptionStart(valid) {
  const text = String(valid || "").trim();
  if (!text) return null;
  const parts = text.match(/\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}/g);
  const start = parts?.[0] || null;
  if (!start) return null;
  const ms = Date.parse(start.replace(" ", "T"));
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}

export async function bigmodelQuota(token) {
  const headers = {
    Authorization: `Bearer ${token}`,
    "User-Agent": "ZCode/3.16.2",
    "x-request-id": randomUUID(),
    Accept: "application/json",
  };
  const limitRes = await directFetch("https://open.bigmodel.cn/api/monitor/usage/quota/limit", {
    headers,
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const limitJson = await limitRes.json().catch(() => null);
  if (limitRes.status === 401 || limitRes.status === 403) {
    return {
      plan: "智谱 BigModel",
      credits: null,
      quotas: {},
      note: "BigModel 凭证被拒绝（401/403），请重新登录",
    };
  }
  if (!limitRes.ok) throw new Error(`BigModel HTTP ${limitRes.status}`);
  if (limitJson?.success === false) {
    return {
      plan: "智谱 BigModel",
      credits: null,
      quotas: {},
      note: limitJson?.msg || "BigModel 返回无可用套餐",
    };
  }

  const limits = Array.isArray(limitJson?.data?.limits) ? limitJson.data.limits : [];
  const quotas = {};
  const parts = [];
  for (const item of limits) {
    const name = bigmodelLimitLabel(item);
    const uniqueName = quotas[name] ? `${name}（${String(item?.type || "额度")}）` : name;
    const total = Number(item?.usage);
    const used = Number(item?.currentValue);
    const remaining = Number.isFinite(Number(item?.remaining))
      ? Number(item.remaining)
      : Math.max(0, (Number.isFinite(total) ? total : 0) - (Number.isFinite(used) ? used : 0));
    const rawReset = Number(item?.nextResetTime);
    let resetAt = null;
    if (Number.isFinite(rawReset) && rawReset > 0) {
      resetAt = new Date(rawReset < 1e12 ? rawReset * 1000 : rawReset).toISOString();
    }
    if (!Number.isFinite(total) && !Number.isFinite(used) && !remaining) continue;
    quotas[uniqueName] = {
      used: Number.isFinite(used) ? used : 0,
      total: Number.isFinite(total) ? total : remaining,
      remaining,
      resetAt,
    };
    parts.push({ name: uniqueName, total, used, remaining });
  }

  let plan = "智谱 BigModel";
  const planDetails = [];
  try {
    const subRes = await directFetch("https://open.bigmodel.cn/api/biz/subscription/list", {
      headers,
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    const subJson = await subRes.json().catch(() => null);
    const rows = Array.isArray(subJson?.data) ? subJson.data : [];
    const valid = rows.filter((row) => row?.status === "VALID" && row?.productName);
    if (valid.length) {
      plan = valid.map((row) => String(row.productName)).join(" / ");
      for (const subscription of valid) {
        const resetAt = bigmodelSubscriptionEnd(subscription.valid);
        const startedAt = bigmodelSubscriptionStart(subscription.valid);
        quotas[`套餐：${String(subscription.productName)}`] = {
          used: 0,
          total: null,
          remaining: null,
          resetAt,
          startedAt,
          kind: "monthly",
        };
        planDetails.push({
          name: String(subscription.productName),
          provider: "zcode-bigmodel",
          channel: "BigModel（x-api-key）",
          endpoint: "https://open.bigmodel.cn/api/anthropic/v1/messages",
          models: zcodeModels.map((model) => model.id),
          startedAt,
          expiresAt: resetAt,
        });
      }
    } else if (rows[0]?.productName) {
      plan = String(rows[0].productName);
    }
  } catch {
    // 套餐名查询失败不影响额度
  }

  const main = parts.find((p) => p.name === "使用时长" && p.total > 0) || parts.find((p) => p.total > 0) || null;
  return {
    plan,
    planDetails,
    credits: main ? Math.max(0, Math.round(main.remaining * 100) / 100) : null,
    quotas,
    ...(parts.length === 0 ? { note: "BigModel 当前没有返回额度项" } : {}),
  };
}

function zcodePlanTimestamp(data, keys) {
  const wanted = new Set(keys);
  const parse = (value) => {
    if (value == null || value === "") return null;
    const numeric = Number(value);
    if (Number.isFinite(numeric) && numeric > 0) {
      const ms = numeric < 1e12 ? numeric * 1000 : numeric;
      return new Date(ms).toISOString();
    }
    const ms = Date.parse(String(value));
    return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
  };
  const visit = (value, depth) => {
    if (!value || typeof value !== "object" || depth > 3) return null;
    for (const [key, child] of Object.entries(value)) {
      if (wanted.has(key)) {
        const parsed = parse(child);
        if (parsed) return parsed;
      }
      const nested = visit(child, depth + 1);
      if (nested) return nested;
    }
    return null;
  };
  return visit(data, 0);
}

const ZCODE_PLAN_START_KEYS = ["start_at", "startTime", "start_time", "valid_from", "current_period_start", "currentPeriodStart", "purchase_time", "purchaseTime", "created_at", "createdAt"];
const ZCODE_PLAN_END_KEYS = ["expire_at", "expires_at", "end_at", "endTime", "end_time", "valid_until", "current_period_end", "currentPeriodEnd", "next_renew_time", "nextRenewTime"];

/**
 * 拉取 marketing/touch 活动投放通道下发的套餐（2026-11-04 借鉴 zcode2api）。
 *
 * 参考实现（dengyie/zcode2api 的 claim.py:fetch_marketing_touch_plans）：
 *   GET {base}/api/v1/marketing/touch?seq=0
 *   → data.deliveries[] → 里面嵌着 zcode_plan 对象或 claim_zcode_plan 按钮动作
 *
 * 它注释说「活动套餐由活动投放下发」，而 /billing/preview 只给常规预览。
 * 我们此前完全没有这个通道，所以「活动赠送的套餐」在我们这里根本不存在。
 *
 * 返回归一后的 `{ plan_name, plan_id }` 数组，供 zcodeQuota 的 pushPlan 消费。
 * 任何异常都返回空数组：这是**附加发现**，不该让整次配额查询失败。
 */
async function fetchZcodeMarketingPlans(token, baseHeaders) {
  const res = await directFetch("https://zcode.z.ai/api/v1/marketing/touch?seq=0", {
    headers: { ...baseHeaders, Accept: "application/json" },
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) return [];
  const body = await res.json().catch(() => null);
  if (!body || Number(body.code) !== 0) return [];
  const deliveries = Array.isArray(body?.data?.deliveries) ? body.data.deliveries : [];

  const out = [];
  const seen = new Set();
  // 递归扫描：套餐可能挂在 deliveries[].args.zcode_plan，
  // 也可能只以 claim_zcode_plan 按钮的形式出现（只有 plan_id，没有名字）。
  const scan = (obj) => {
    if (Array.isArray(obj)) {
      for (const item of obj) scan(item);
      return;
    }
    if (!obj || typeof obj !== "object") return;

    const zp = obj.zcode_plan || obj.zcodePlan;
    if (zp && typeof zp === "object") {
      const name = String(zp.plan_name || zp.planName || zp.name || "").trim();
      const id = String(zp.plan_id || zp.planId || "").trim();
      const key = id || name;
      if ((name || id) && !seen.has(key)) {
        seen.add(key);
        out.push({ plan_name: name || id, plan_id: id || null, marketing: true, raw: zp });
      }
    }

    const action = obj.action;
    if (action && typeof action === "object" && action.type === "claim_zcode_plan") {
      const args = action.args || {};
      const id = String(args.plan_id || args.planId || "").trim();
      if (id && !seen.has(id)) {
        seen.add(id);
        out.push({ plan_name: id, plan_id: id, marketing: true });
      }
    }

    for (const value of Object.values(obj)) scan(value);
  };
  scan(deliveries);
  return out;
}

export async function zcodeQuota(account, token) {
  // 只有 Coding Plan JWT 能打 billing 家族；API Key / BigModel 通道上游没有
  // 套餐余额接口，直接返回说明，避免把 401 当成页面错误。
  if (account.provider === "zcode-bigmodel") {
    return bigmodelQuota(token);
  }
  const isJwt = String(token).split(".").length === 3;
  if (!isJwt) {
    return {
      plan: "ZCode API Key",
      credits: null,
      quotas: {},
      note: "API Key 通道没有套餐余额接口（仅 Coding Plan JWT 支持）",
    };
  }
  const { zcodeDeviceMid, zcodeBillingStatus } = await import("../../accounts/tasks.js");
  const mid = zcodeDeviceMid(account.meta || {});
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: "application/json",
    "Content-Type": "application/json",
    "User-Agent": "ZCode/3.16.2",
    "HTTP-Referer": "https://zcode.z.ai",
    "X-Title": "Z Code@electron",
    "X-ZCode-App-Version": "3.16.2",
    "X-Platform": "darwin-arm64",
    "X-Release-Channel": "stable",
    "X-Client-Language": "zh-CN",
    "X-Client-Timezone": "Asia/Shanghai",
    "X-Os-Category": "darwin",
    "X-Os-Version": "14.5",
    "X-Device-Mid": mid,
  };
  const currentPromise = zcodeBillingStatus(token, account.meta || {});
  const res = await directFetch("https://zcode.z.ai/api/v1/zcode-plan/billing/balance", {
    headers,
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const json = await res.json().catch(() => null);
  if (res.status === 401 || res.status === 403) {
    return {
      plan: "ZCode",
      credits: null,
      quotas: {},
      note: "上游拒绝套餐查询（仅 Coding Plan JWT 支持，API Key/OAuth 通道无此接口）",
    };
  }
  if (!res.ok) throw new Error(`ZCode HTTP ${res.status}`);

  const data = json?.data || {};
  const quotas = {};
  let credits = 0;
  for (const item of Array.isArray(data.balances) ? data.balances : []) {
    const baseName = String(item?.show_name || item?.model || "额度");
    const name = quotas[baseName] ? `${baseName}（${String(item?.model || "套餐")}）` : baseName;
    const total = Number(item?.total_units) || 0;
    const used = Number(item?.used_units) || 0;
    const remaining = Number(item?.remaining_units);
    const remain = Number.isFinite(remaining) ? remaining : Math.max(0, total - used);
    if (total <= 0 && remain <= 0) continue;
    quotas[name] = {
      used,
      total: total || remain,
      remaining: remain,
      resetAt: zcodePlanTimestamp({ expires_at: item?.expires_at }, ["expires_at"]),
    };
    credits += remain;
  }
  const current = await currentPromise;
  const currentData = current?.ok ? current.data : null;
  const balanceExpiries = Object.values(quotas).map((quota) => quota.resetAt).filter(Boolean).sort();
  const startedAt = zcodePlanTimestamp(currentData, ZCODE_PLAN_START_KEYS) || zcodePlanTimestamp(data, ZCODE_PLAN_START_KEYS);
  const expiresAt = zcodePlanTimestamp(currentData, ZCODE_PLAN_END_KEYS) || zcodePlanTimestamp(data, ZCODE_PLAN_END_KEYS) || balanceExpiries[0] || null;

  // ── 套餐来源之二：marketing/touch 活动投放（2026-11-04 借鉴 zcode2api）──
  //
  // 参考实现（dengyie/zcode2api 的 claim.py:preview_plans）会**合并两个通道**：
  //   1. /billing/preview          常规预览端点
  //   2. /api/v1/marketing/touch   活动投放端点（注释称「活动套餐由此下发」）
  // 我们此前只看 billing/balance 与 billing/current，**活动赠送的套餐完全看不到** ——
  // 这可能正是「领不到鸡蛋」的一部分原因。
  //
  // 这里只做「发现」：把 marketing 下发的套餐也加进 planList，让账号页能看到、
  // 让 claiming 有目标。失败静默（活动接口本来就可能不存在），不阻断主流程。
  let marketingPlans = [];
  try {
    marketingPlans = await fetchZcodeMarketingPlans(token, headers);
  } catch {
    marketingPlans = [];
  }

  // ── 一个账号有几个套餐就报几条 ──────────────────────────────
  // 旧实现只按 `data.plan_name` 造**一条** planDetails，且把 endpoint 写死成
  // zcode-plan：同一账号同时持有 Start Plan 与 Idle（闲时）两个套餐时，第二个
  // 套餐的端点/模型/时间窗全部丢失，面板上表现为「空的」或只有一条。
  // 现在优先按上游给的套餐数组逐条展开；拿不到数组才回落到单条 plan_name。
  const planList = [];
  const pushPlan = (raw) => {
    const name = String(raw?.plan_name || raw?.planName || raw?.name || raw?.product_name || raw?.productName || "").trim();
    if (!name) return;
    // plan_id 必须透传：活动投放通道只给 id、不给名字时，领取要靠它打 claim。
    // 此前只存 name，导致「发现了活动套餐却领不到」（2026-11-04 审计 P1）。
    const planId = String(raw?.plan_id || raw?.planId || "").trim() || null;
    // 去重键：有 id 用 id（同名不同 id 是不同活动），没 id 回落到名字
    const key = planId || name;
    if (planList.some((plan) => (plan.planId || plan.name) === key)) return;
    planList.push({
      name,
      planId,
      marketing: raw?.marketing === true,
      startedAt: zcodePlanTimestamp(raw, ZCODE_PLAN_START_KEYS) || startedAt,
      expiresAt: zcodePlanTimestamp(raw, ZCODE_PLAN_END_KEYS) || expiresAt,
    });
  };
  for (const source of [data, currentData]) {
    if (!source || typeof source !== "object") continue;
    for (const key of ["plans", "subscriptions", "plan_list", "planList"]) {
      const list = Array.isArray(source[key]) ? source[key] : [];
      for (const entry of list) pushPlan(entry);
    }
    // balance 与 billing/current 都可能各自带一个 plan_name；两个都收，
    // 不能只在没有 plans 数组时才看其中一个，否则第二个套餐仍会被丢掉。
    pushPlan(source);
  }
  // 活动投放通道发现的套餐（去重交给 pushPlan）
  for (const entry of marketingPlans) pushPlan(entry);
  if (planList.length === 0) pushPlan({ plan_name: "Start Plan" });

  /** 套餐名 → 该套餐真实走的端点与模型集（与 accounts/providers/ 的 channel 常量一致）。 */
  const zcodePlanShape = (name) => {
    const lower = name.toLowerCase();
    // 闲时/夜间档：off-peak 端点，模型集是 GLM-5.3 与 GLM-5.3-Flash
    if (/idle|off.?peak|闲时|夜间|night|global\s*build/.test(lower)) {
      return { providerId: "zcode-offpeak", channel: "Idle（闲时）", endpoint: "https://zcode.z.ai/api/v1/off-peak/anthropic/v1/messages", models: zcodeQuotaPlanModels };
    }
    // 加速卡
    if (/highspeed|加速/.test(lower)) {
      return { providerId: "zcode-highspeed", channel: "Highspeed（加速卡）", endpoint: "https://zcode.z.ai/api/v1/highspeed/anthropic/v1/messages", models: zcodeQuotaPlanModels };
    }
    // Start Plan（免费套餐）
    if (/^start plan$/.test(lower)) {
      return { providerId: "zcode-start-plan", channel: "Start Plan（Bearer）", endpoint: "https://zcode.z.ai/api/v1/zcode-plan/anthropic/v1/messages", models: zcodeStartPlanModels };
    }
    // 其余活动/付费套餐走套餐平面主端点
    return { providerId: "zcode-start-plan", channel: `${name}（Bearer）`, endpoint: "https://zcode.z.ai/api/v1/zcode-plan/anthropic/v1/messages", models: zcodeModels };
  };

  const planDetails = planList.map((plan) => {
    const shape = zcodePlanShape(plan.name);
    return {
      name: plan.name,
      // 领取流程靠它打 billing/claim；活动套餐尤其重要（只有 id 没有名字）
      planId: plan.planId || null,
      marketing: plan.marketing === true,
      provider: account.provider,
      providerId: shape.providerId,
      channel: shape.channel,
      endpoint: shape.endpoint,
      models: shape.models.map((model) => model.id),
      startedAt: plan.startedAt,
      expiresAt: plan.expiresAt,
      quotas,
    };
  });

  return {
    plan: planList.map((plan) => plan.name).join(" / "),
    planDetails,
    credits,
    quotas,
  };
}

export async function xhxQuota(token, meta = {}) {
  const { xiaohuanxiongBalance } = await import("../../gateway/xiaohuanxiong.js");
  // deviceId 从账号 meta 传下去：已绑定的号必须沿用上游下发的那份，
  // 重新派生等于换设备（见 gateway/xiaohuanxiong.js::desktopDeviceId）。
  const data = await xiaohuanxiongBalance(token, { deviceId: meta.deviceId || "" });
  if (data.error) throw new Error(data.error);
  const total = Number(data.available) || 0;
  const now = Date.now();
  const activeGrants = (Array.isArray(data.grants) ? data.grants : []).filter((grant) => {
    if (!(Number(grant?.points) > 0)) return false;
    if (!grant?.expireAt) return true;
    const expiry = Date.parse(grant.expireAt);
    return !Number.isFinite(expiry) || expiry > now;
  });

  // ── 限时积分：用「每包 300」反推实际到期时间 ───────────────────────
  // 上游的每日积分发放是：每天 00:00 发 300 分，各自在第 7 天 23:59:59 过期。
  // 所以手上任何时刻都是**若干 300 的包叠加**，余额 ÷ 300 = 还剩几个包。
  //
  // 用户要求（2026-11）：不要展示一堆 bonus/奖励/加油包行，只留「限时积分」一行，
  // 并且到期时间要按「剩几个包」算出来 —— 而不是笼统地取最近一个包的 expire_at。
  //
  // 算法：
  //   · 按 expire_at 升序排包（上游先消耗最早到期的）
  //   · 从最早那个包开始逐个「吃掉」余额，余额在哪一个包里耗尽，
  //     那个包的 expire_at 就是**实际到期时间**
  //     —— 因为排在它之后的包都还没轮到消耗，不会先到期
  //   · 包大小不固定时（有 500 之类的），仍按每个包自己的 points 逐个扣
  const UNIT = 300; // 每日积分单包分值，用于「第几个到期」的直观换算
  const expiringGrants = activeGrants
    .filter((grant) => grant.expireAt && Number.isFinite(Date.parse(grant.expireAt)))
    .sort((a, b) => Date.parse(a.expireAt) - Date.parse(b.expireAt));
  const expiringTotal = round2(
    expiringGrants.reduce((sum, grant) => sum + (Number(grant.points) || 0), 0),
  );
  const dailyRemaining = Number(data.daily);
  const remaining = Number.isFinite(dailyRemaining)
    ? round2(Math.max(0, dailyRemaining))
    : expiringTotal;

  // 余额在哪个包里耗尽，就在那个包的到期时刻失效
  let actualExpiry = null;
  if (remaining > 0 && expiringGrants.length) {
    let left = remaining;
    for (const grant of expiringGrants) {
      const pts = Number(grant.points) || 0;
      if (left <= pts) {
        actualExpiry = grant.expireAt;
        break;
      }
      left -= pts;
    }
    // 余额比所有限时包加起来还多（上游口径差异），退回最后一个包的到期时刻
    if (!actualExpiry) actualExpiry = expiringGrants[expiringGrants.length - 1].expireAt;
  }

  // 「几个包 × 300」——给用户一个直观的换算（前端 note 里也用它）
  const packsLeft = remaining > 0 ? Math.ceil(remaining / UNIT) : 0;

  const quotas = {};

  // ── 两条进度条：限时积分 / 永久积分 ──────────────────────────────
  // 用户要求（2026-11，第二次澄清）：
  //   · 只针对「限时积分」做按包 300 的到期推算
  //   · 限时积分的**发放记录不要显示**（不再把 grants 传给前端）
  //   · 永久积分要保留，并且**合并成一条**，不要再拆成
  //     奖励积分 / 桌面端登录奖励 / 新人注册礼包 / 加油包 四行
  //
  // 永久积分口径：上游 available_points 是「限时 + 永久」的合计，
  // 所以永久 = max(0, available - 限时余额)。这样三条数永远自洽
  // （限时 + 永久 = 可用），不会出现「各包加起来对不上可用分」。
  const permanentRemaining = round2(Math.max(0, total - remaining));
  // 永久积分的「总量」= 所有不过期发放之和（含已消耗），拿不到就退回当前余额
  const permanentGranted = round2(
    activeGrants
      .filter((grant) => !grant.expireAt || !Number.isFinite(Date.parse(grant.expireAt)))
      .reduce((sum, grant) => sum + (Number(grant.points) || 0), 0),
  );

  if (expiringTotal > 0 || remaining > 0) {
    quotas["限时积分"] = {
      used: round2(Math.max(0, expiringTotal - remaining)),
      total: Math.max(expiringTotal, remaining),
      remaining,
      resetAt: actualExpiry,
      // 不传 grants —— 用户明确不要看发放记录
      // 实际到期 = 余额在第几个包里耗尽，那个包的过期时刻。
      // 时区固定 Asia/Shanghai：服务器跑 UTC，不指定的话会显示成 15:59:59
      // 而不是上游真实的 23:59:59，看起来像「提前 8 小时到期」。
      note: actualExpiry
        ? `剩 ${packsLeft} 个包（每包 ${UNIT}），${new Date(actualExpiry).toLocaleString("zh-CN", { hour12: false, timeZone: "Asia/Shanghai" })} 到期`
        : "无限时积分",
    };
  }

  if (permanentRemaining > 0 || permanentGranted > 0) {
    quotas["永久积分"] = {
      used: round2(Math.max(0, permanentGranted - permanentRemaining)),
      total: Math.max(permanentGranted, permanentRemaining),
      remaining: permanentRemaining,
      resetAt: null,
      // 合并说明：这一行现在是「奖励积分 + 桌面端登录奖励 + 新人礼包 + 加油包」的总和
      note: "奖励 / 桌面端登录奖励 / 新人礼包 / 加油包 已合并",
    };
  }

  return {
    plan: "小浣熊",
    credits: total,
    quotas,
  };
}

async function traeQuota(token, meta) {
  const { traeUsage } = await import("../../gateway/trae.js");
  const data = await traeUsage(token, meta);
  if (data.error) throw new Error(data.error);

  // ── 按权益包分桶（每个包有自己的到期时间）────────────────────
  // 客户端用量页是一行一个包：「每月登录赠送 500/500 2026/11/30 23:59 到期」。
  // 旧实现把所有包合成一行 `剩余积分` 且 `resetAt: null`，
  // 于是页面上全部显示「永久」—— 与官方界面完全不符。
  //
  // 同名包会重复发放（每日签到攒下 7~10 批），逐条列会变成
  // 「签到奖励 (3)(4)(5)…」一长串。这里按名字合并：
  //   金额累加，到期时间取**最早**的那批 —— 系统和官方提示一致，
  //   「优先使用快到期积分」，最早到期的最该被看见。
  //
  // 例外：只要有一批是**永久**（无 expiresAt），合并行就标永久。
  // 否则「100 限时 + 200 永久」会被标成限时，让人以为 300 分全要过期。
  const quotas = {};
  const buckets = Array.isArray(data.buckets) ? data.buckets : [];
  for (const bucket of buckets) {
    const name = String(bucket?.name || "Trae 积分").trim();
    const total = Number(bucket?.total) || 0;
    const used = Math.max(0, Number(bucket?.used) || 0);
    const expiresAt = bucket?.expiresAt || null;
    const existing = quotas[name];
    if (existing) {
      existing.used += used;
      if (bucket?.unlimited) {
        existing.unlimited = true;
        existing.remaining = -1;
      } else {
        existing.total += total;
        existing.remaining = Math.max(0, existing.total - existing.used);
      }
      if (!expiresAt) {
        // 出现永久批次 → 整体标永久
        existing.permanent = true;
        existing.resetAt = null;
      } else if (!existing.permanent) {
        const prev = existing.resetAt ? Date.parse(existing.resetAt) : null;
        if (prev == null || expiresAt < prev) existing.resetAt = new Date(expiresAt).toISOString();
      }
      continue;
    }
    quotas[name] = {
      used,
      total,
      remaining: bucket?.unlimited ? -1 : Math.max(0, total - used),
      resetAt: expiresAt ? new Date(expiresAt).toISOString() : null,
      ...(bucket?.unlimited ? { unlimited: true } : {}),
      ...(!expiresAt ? { permanent: true } : {}),
    };
  }
  // 全都没有分桶信息时退回单行合计（至少数字是对的）
  if (Object.keys(quotas).length === 0) {
    quotas["剩余积分"] = { used: data.used, total: data.limit, resetAt: null };
  }

  return {
    plan: data.plan || "Trae SOLO",
    credits: data.remain,
    quotas,
  };
}

/**
 * OpenCode Go 账号的套餐标签（三档）。usage 请求三档共用真实的
 * /zen/go/v1/usage（上游不按档位分端点，编造新端点必 404），
 * 标签只随 meta.opencodePlan 变，让三档账号的卡片认得出自己是谁。
 */
const OPENCODE_PLAN_LABELS = {
  go: "OpenCode Go",
  "go-plus": "OpenCode Go Plus",
  "go-teams": "OpenCode Go Teams",
};

async function opencodeQuota(token, meta = null) {
  // usage 端点固定：Go 系三档全是 /zen/go/v1/usage（不要编造 /zen/go-plus/v1/usage
  // 这类端点——上游没有它）；只有 opencode-zen 才是 /zen/v1/usage。
  const usageUrl = "https://opencode.ai/zen/go/v1/usage";
  const planLabel = OPENCODE_PLAN_LABELS[meta?.opencodePlan] || OPENCODE_PLAN_LABELS.go;
  const res = await directFetch(usageUrl, {
    headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const json = await res.json().catch(() => null);
  if (!res.ok) throw new Error(`${planLabel} HTTP ${res.status}`);
  const usage = json?.usage || {};
  const quotas = {};
  for (const [key, name] of [["rolling", "Rolling"], ["weekly", "Weekly"], ["monthly", "Monthly"]]) {
    const window = usage[key];
    if (!window || typeof window !== "object") continue;
    const consumed = Math.max(0, Math.min(100, Number(window.percent) || 0));
    quotas[name] = {
      used: consumed,
      total: 100,
      percent: true,
      resetAt: window.resetsAt || null,
    };
  }
  const rolling = quotas.Rolling;
  return {
    plan: planLabel,
    credits: rolling ? Math.round(100 - rolling.used) : null,
    quotas,
  };
}

async function qoderQuota(account, token) {
  const { qoderBalance } = await import("../../gateway/qoder.js");
  const realm = account.provider === "qoder-cn" ? "cn" : "intl";
  const body = await qoderBalance(token, realm, account.meta?.uid || "");
  if (body?.error) throw new Error(body.error);
  const quota = body.userQuota || {};
  const remaining = Number(quota.remaining ?? quota.remain ?? quota.total - quota.used) || 0;
  const limit = Number(quota.total ?? quota.limit) || 0;
  const used = Number(quota.used) || 0;
  const addOn = Number(body.addOnQuota?.remaining) || 0;
  return {
    plan: body.planName || body.plan || "Qoder",
    credits: remaining + addOn,
    quotas: {
      套餐额度: { used, total: limit, resetAt: quota.expiresAt || null },
      ...(addOn > 0 ? { 附加额度: { used: 0, total: addOn, resetAt: null } } : {}),
    },
  };
}

function museWebTopupDisplay(q) {
  const text = String(q?.topupText || "");
  const usedMatch = text.match(/已使用\s*([\d.]+)\s*%/);
  const remainingMatch = text.match(/剩余\s*([\d.]+)\s*(亿|万)?\s*个?词元/);
  const usedPercent = usedMatch ? Number(usedMatch[1]) : null;
  let displayValue = null;
  if (remainingMatch) {
    const unit = remainingMatch[2];
    displayValue = Number(remainingMatch[1]) * (unit === "亿" ? 100_000_000 : unit === "万" ? 10_000 : 1);
  }
  const total = Number(q?.topupTotal) || 0;
  const balance = Number(q?.topupBalance) || 0;
  return {
    displayText: text,
    displayValue: Number.isFinite(displayValue) ? displayValue : balance,
    usedPercent: Number.isFinite(usedPercent) ? usedPercent : (total > 0 ? (100 * (total - balance)) / total : null),
  };
}

export function buildMuseWebCreditDetails(q) {
  const topupTotal = Number(q?.topupTotal) || 0;
  const topupBalance = Number(q?.topupBalance) || 0;
  const display = museWebTopupDisplay(q);
  return {
    weekly: {
      used: q?.percentUsed ?? null,
      total: 100,
      remaining: q?.remainingPercent ?? null,
      resetAt: q?.resetsAt || null,
      note: q?.resetText || null,
      percent: true,
    },
    extraTokens: {
      used: Math.max(0, topupTotal - topupBalance),
      total: topupTotal,
      remaining: topupBalance,
      unit: "词元",
      note: "从不过期",
      displayText: display.displayText,
      displayValue: display.displayValue,
      usedPercent: display.usedPercent,
    },
  };
}

function buildLobsteraiQuotas(b) {
  const quotas = {};
  for (const it of Array.isArray(b?.items) ? b.items : []) {
    const label = String(it.label || "").trim() || "积分";
    const rem = round2(Number(it.remaining) || 0);
    const note = it.count > 1 ? `${label} ${rem}（${it.count} 笔）` : `${label} ${rem}`;
    quotas[label] = { used: 0, total: rem, balance: rem, resetAt: it.resetAt || null, note };
  }
  const itemsSum = round2(Object.values(quotas).reduce((s, q) => s + (Number(q.balance) || 0), 0));
  if (b?.balance != null && Number.isFinite(Number(b.balance))) {
    if (Object.keys(quotas).length === 0) {
      quotas["可用积分"] = {
        used: 0,
        total: round2(b.balance),
        balance: round2(b.balance),
        resetAt: b.expiring?.[0]?.expiresAt || null,
      };
    } else if (round2(b.balance - itemsSum) > 0.01) {
      const diff = round2(b.balance - itemsSum);
      quotas["其他积分"] = { used: 0, total: diff, balance: diff, resetAt: null, note: `其他积分 ${diff}` };
    }
  }
  return quotas;
}

const DAILY_QUOTA_NAME_RE = /今日|每日|当天|日结|daily/i;
// ★ 2026-11-17：标签统一后月度窗口叫「月窗口」（原来是「月限额」）。
//   正则必须同时认两套，否则改名当天所有月度窗口会被判成 kind="window"，
//   pickPaceCandidate / representative 的月优先逻辑随即失效（选号排序跟着错）。
const MONTHLY_QUOTA_NAME_RE = /每月|月度|月限额|月窗口|monthly/i;
const DAY_MS = 24 * 60 * 60_000;
const DAILY_RESET_OFFSET_MS = 8 * 60 * 60_000;

function quotaResetMs(raw) {
  if (raw == null || raw === "") return null;
  const numeric = Number(raw);
  const parsed = Number.isFinite(numeric) ? numeric : Date.parse(raw);
  const ms = parsed > 0 && parsed < 100_000_000_000 ? parsed * 1000 : parsed;
  return Number.isFinite(ms) && ms > 0 ? ms : null;
}

function nextDailyResetMs(now) {
  const local = new Date(now + DAILY_RESET_OFFSET_MS);
  local.setUTCHours(0, 0, 0, 0);
  return local.getTime() + DAY_MS - DAILY_RESET_OFFSET_MS;
}

function quotaRowRemaining(q) {
  if (q?.balance != null && Number.isFinite(Number(q.balance))) return Number(q.balance);
  if (q?.remaining != null && Number.isFinite(Number(q.remaining))) return Number(q.remaining);
  const total = Number(q?.total);
  if (!Number.isFinite(total)) return null;
  const used = Number.isFinite(Number(q?.used)) ? Number(q.used) : 0;
  return Math.max(0, total - used);
}

/**
 * 额度制式：决定「账号之间按什么排」。
 *
 *   积分制（credits）—— 上游给的是可累加的积分数（CodeBuddy / 小浣熊 / Qoder /
 *     CodeArts / OfficeAce …）。积分是**会被烧掉的存量**，谁先见底谁先没得用，
 *     所以按「最早到期的那个桶」排：Bonus Pack / 限时包这类过期就作废的必须先用。
 *
 *   进度条额度制（percent）—— 上游只给已用比例（OpenCode 的 Rolling/Weekly/Monthly、
 *     KimiCode 的 5小时/周/月限额、Muse、Accio …）。这类套餐没有可烧的存量，
 *     真正的总闸门是**月限额**：月窗口用满就整体不可用，周/日窗口自己会刷回。
 *     所以按「月额度到期时间」排，而不是按最近一次窗口重置时间排。
 *
 * 两种制式不能共用一条规则：进度条渠道按月排是对的，把它按「最近窗口重置」
 * 排会让所有账号挤在同一个滚动窗口上，反而失去区分度。
 *
 * ── 只认 `percent` 字段，不认名字 ──────────────────────────
 * CodeBuddy 也有叫「Monthly」的补量包，但它是**积分数**（有 total/used 数值）；
 * 按名字匹配会把它误判成进度条制，进而把「Bonus Pack 优先」整条规则跳掉。
 * 制式由上游数据的形状决定，名字只是展示文案。
 */
function isPercentModeQuota(q) {
  return q?.percent === true;
}

const WEEK_WINDOW_NAME_RE = /week|周/i;

/**
 * 进度条制渠道的「节奏窗口」：真正限制消费速度的那一层。
 *
 * 进度条套餐常常同时有月总额度和周上限。**周上限才是节奏闸门**：
 * 一周内根本用不完月额度（OpenCode 就是典型），所以「这个账号还能不能再烧」
 * 由周窗口决定，不是由月到期日决定。按周排 = 优先消费「本周窗口马上要刷新、
 * 剩余额度即将作废」的账号，和积分制那边的 Bonus Pack 逻辑同源。
 *
 * 取窗口的顺序：
 *   1. 有周窗口 → 周（速度闸门；OpenCode / KimiCode / Ollama / Muse 都属这类）
 *   2. 没周窗口、有月窗口 → 月（没有周限速时，月就是总量闸门）
 *   3. 两者都没有（Accio / KimiWork 那种只有一条额度行）→ 按它自己的到期时间
 *
 * Ollama 的 Session(5小时) 不参与排序：它两小时后就重置，按它排比不出区别，
 * 只作可用性闸门用（见 accounts/selection.js 的 ollamaSessionWeeklyPriority）。
 */
function pickPaceCandidate(candidates) {
  if (!Array.isArray(candidates) || candidates.length === 0) return null;
  const week = candidates.find((candidate) => WEEK_WINDOW_NAME_RE.test(String(candidate?.name || "")));
  if (week) return week;
  const month = candidates.find(isMonthlyQuotaCandidate);
  if (month) return month;
  // 只有一条额度行 / 只有小时窗口：没有可比的更长窗口，按最早的到期时间走
  return candidates
    .slice()
    .sort((a, b) => Date.parse(a?.expiresAt) - Date.parse(b?.expiresAt))[0];
}

function isMonthlyQuotaCandidate(candidate) {
  return candidate?.kind === "monthly" || MONTHLY_QUOTA_NAME_RE.test(String(candidate?.name || ""));
}

export function quotaExpiryMeta(quotas) {
  const now = Date.now();
  const entries = Object.entries(quotas || {})
    // 汇总行（`summary: true`，如小浣熊的「可用积分」）不是额度桶，不参与排序：
    // 它是「限时 + 永久」的合计，混进来会让限时额度耗尽的账号看着还有额度。
    .filter(([, q]) => q?.summary !== true);
  // 制式看整体：只要存在百分比轴的行，这就是进度条额度制渠道。
  // 混装（加油包这种真额度 + 百分比窗口，如 KimiCode）仍算百分比制 ——
  // 它真正的总闸门是月限额，加油包只是额外买量。
  const mode = entries.some(([, q]) => isPercentModeQuota(q)) ? "percent" : "credits";
  const candidates = entries
    .map(([name, q]) => {
    // 「限时积分」是**日结**的限时包（小浣熊：每天发 300、7 天过期），
    // 必须按 daily 处理 —— 否则它落到 kind="window" 拿不到日额度优先级，
    // 账号已经烧到永久积分了还排在前面（用户实测「用完不切号」）。
    const daily = DAILY_QUOTA_NAME_RE.test(name) || /限时/.test(name);
    const monthly = !daily && (q?.kind === "monthly" || MONTHLY_QUOTA_NAME_RE.test(name));
    const resetAt = quotaResetMs(q?.resetAt)
      ?? (daily ? nextDailyResetMs(now) : null);
    return {
      name,
      kind: daily ? "daily" : monthly ? "monthly" : resetAt == null ? "permanent" : "window",
      daily,
      percent: q?.percent === true,
      // refill 由 provider 侧判定（accounts/usage.js：补量包 true、Bonus 包 false）。
      // 这里只做透传：积分制排序要区分「到期会补回」和「到期即作废」，光看名字分不出来。
      ...(typeof q?.refill === "boolean" ? { refill: q.refill } : {}),
      state: resetAt == null ? "permanent" : resetAt > now ? "time_limited" : "expired",
      expiresAt: resetAt == null ? null : new Date(resetAt).toISOString(),
      remaining: quotaRowRemaining(q),
    };
  });
  const future = candidates
    .filter((item) => item.state === "time_limited")
    .sort((a, b) => Date.parse(a.expiresAt) - Date.parse(b.expiresAt));
  // 进度条制渠道额外给出「节奏窗口」：排序按它走，见 pickPaceCandidate 的注释。
  const pace = mode === "percent" ? pickPaceCandidate(candidates) : null;
  const paceName = pace ? pace.name : null;
  if (future.length) {
    const daily = future.find((item) => item.daily);
    const monthly = future.find((item) => item.kind === "monthly");
    /**
     * 账号「总到期时间」用哪一条额度桶代表。
     *
     * ★ 2026-11-18 修（用户报「OpenDesign 到期时间比 CodeBuddy 早，却先用 CodeBuddy」）：
     *   原来的顺序是 `daily || monthly || future[0]` —— 对**百分比双窗口渠道**
     *   （Ollama / OpenDesign / KimiCode）来说 future[0] 就是**5 小时窗口**，
     *   于是 `quotaExpiry.expiresAt` 被写成「几小时后」。
     *
     *   这个字段是账号页/额度页展示的「到期」，也是外部判断「谁该先烧」的第一印象。
     *   写成 5 小时窗口之后：
     *     · 页面上 OpenDesign 显示「今天 09:44 到期」，而它的真实约束是周窗口 11-24；
     *     · 用户拿这个数字去和 CodeBuddy 的 Bonus Pack（11-23）比，得出
     *       「OpenDesign 更晚，为什么先烧 CodeBuddy」的困惑 —— 而排序其实用的是
     *       paceName（周窗口），两者口径不一致。
     *
     *   修法：**百分比渠道优先用节奏窗口代表总到期**（与 quotaPriority 的口径对齐），
     *   其次才是 daily / monthly / 最早的 future。积分制渠道行为完全不变。
     */
    const paceCandidate = mode === "percent" && paceName
      ? future.find((item) => item.name === paceName)
      : null;
    const representative = paceCandidate || daily || monthly || future[0];
    return { state: "time_limited", expiresAt: representative.expiresAt, candidates, mode, paceName };
  }
  const past = candidates
    .filter((item) => item.state === "expired")
    .sort((a, b) => Date.parse(b.expiresAt) - Date.parse(a.expiresAt));
  if (past.length) return { state: "expired", expiresAt: past[0].expiresAt, candidates, mode, paceName };
  return { state: Object.keys(quotas || {}).length ? "permanent" : "unknown", expiresAt: null, candidates, mode, paceName };
}

let expiredQuotaRefresh = null;
/**
 * 上次刷新尝试的时间戳 + 连续失败次数。
 *
 * 为什么需要节流：`hasExpiredQuotaMetadata` 只看「有没有过期的到期时刻」，
 * 如果某个账号的额度接口恰好查不通（凭据失效 / 上游 5xx），元数据会**保持过期**，
 * 于是每次请求都判定「该刷新」→ 全量查询所有账号（每个 8s 超时），
 * 把网关打进「每请求都先等额度查询」的死循环。
 *
 * 直连路径本来没有这次刷新，是本次改动加上的，影响面比分组路径大得多，
 * 所以必须有冷却：失败后按指数退避封顶 QUOTA_REFRESH_MAX_BACKOFF_MS。
 */
let lastQuotaRefreshAt = 0;
let quotaRefreshFailures = 0;
const QUOTA_REFRESH_MIN_INTERVAL_MS = 60_000;
const QUOTA_REFRESH_MAX_BACKOFF_MS = 30 * 60_000;

export function hasExpiredQuotaMetadata(accounts) {
  const now = Date.now();
  return (accounts || []).some((account) => {
    const expiry = account?.meta?.quotaExpiry;
    if (Array.isArray(expiry?.candidates)) {
      return expiry.candidates.some((candidate) => {
        const at = Date.parse(candidate?.expiresAt);
        return Number.isFinite(at) && at <= now;
      });
    }
    const at = Date.parse(expiry?.expiresAt);
    return Number.isFinite(at) && at <= now;
  });
}

/** 距上次刷新尝试是否已经过了退避窗口。 */
function quotaRefreshAllowed(now = Date.now()) {
  const backoff = quotaRefreshFailures === 0
    ? QUOTA_REFRESH_MIN_INTERVAL_MS
    : Math.min(QUOTA_REFRESH_MIN_INTERVAL_MS * 2 ** quotaRefreshFailures, QUOTA_REFRESH_MAX_BACKOFF_MS);
  return now - lastQuotaRefreshAt >= backoff;
}

/** 到期后首次调用先刷新元数据，避免午夜后仍按昨天的余额和耗尽状态排队。 */
export async function refreshExpiredQuotas(accounts, { refreshFn = queryAllQuotas, readFn = readAccounts } = {}) {
  if (!hasExpiredQuotaMetadata(accounts)) return false;
  if (!quotaRefreshAllowed()) return false;
  lastQuotaRefreshAt = Date.now();
  if (!expiredQuotaRefresh) expiredQuotaRefresh = (async () => refreshFn())();
  try {
    await expiredQuotaRefresh;
    quotaRefreshFailures = 0;
  } catch (err) {
    // 失败也要推进退避计数：否则查不通的账号会让每个请求都重试一次全量查询。
    quotaRefreshFailures = Math.min(quotaRefreshFailures + 1, 8);
    throw err;
  } finally {
    expiredQuotaRefresh = null;
  }
  const latest = await readFn();
  accounts.splice(0, accounts.length, ...latest);
  return true;
}

export async function queryAllQuotas() {
  const accounts = await readAccounts();
  let expiryDirty = false;
  const results = await Promise.all(accounts.map(async (account) => {
    const meta = providerMeta(account.provider) || {};
    const base = {
      id: account.id,
      provider: account.provider,
      family: meta.family || account.provider,
      label: account.label || "",
      checkedAt: new Date().toISOString(),
      plan: null,
      credits: null,
      quotas: {},
      error: null,
    };
    try {
      /**
       * 免密钥渠道（kilo-free / opencode-zen-free）：占位账号的 token 恒为空，
       * 上游也没有额度接口 —— 这不是错误。
       *
       * 此前这里落到下面的 `if (!token) throw`，额度页把两个可用渠道显示成
       * 「凭据不可用」，用户会以为账号坏了。这里直接给说明型结果：
       * 不打上游、不编数字（credits null / quotas {}），只回答「为什么没有额度」。
       * 文案与 web/js/data/channels.js 的 notice 同源（后端取渠道常量里的
       * privacyNotice / quotaNotice，两句是同一份提示），且不得出现
       * 「凭据」「失效」——那会再次把人引向「账号有问题」的错误结论。
       */
      if (isKeylessProvider(account.provider)) {
        const provider = getProvider(account.provider);
        const label = String(provider?.placeholderAccount?.label || provider?.label || account.provider)
          .replace(/（免密钥）$/, "");
        const notice = String(provider?.quotaNotice || provider?.privacyNotice || "").trim();
        return {
          ...base,
          plan: `${label} · 免密钥`,
          credits: null,
          quotas: {},
          // 前端据此把该行归到「无额度接口」而不是「余额 0」（见 quotas.js）
          noteOnly: true,
          note: [notice, "免密钥渠道：无需登录，上游不提供额度接口；可用性以实际调用为准"]
            .filter(Boolean)
            .join(" "),
        };
      }
      const token = await getToken(account);
      if (!token) throw new Error("凭据不可用");
      let result;
      if (base.family === "codebuddy") result = await withTimeout(() => codebuddyQuota(account, token));
      else if (base.family === "minimax") result = await withTimeout(() => minimaxQuota(account, token));
      else if (base.family === "mimo") {
        const { mimoPlanQuota } = await import("../../gateway/mimo-plan.js");
        result = await withTimeout(() => mimoPlanQuota(account, token));
      }
      else if (base.family === "catpaw") result = await withTimeout(() => catpawQuota(account, token));
      else if (base.family === "loomy") result = await withTimeout(() => loomyQuota(account, token));
      else if (base.family === "zcode") result = await withTimeout(() => zcodeQuota(account, token));
      else if (base.family === "monkeycode") {
        const { monkeycodeBalance } = await import("../../gateway/monkeycode.js");
        result = await withTimeout(() => monkeycodeBalance(account.provider, token, account.meta || {}));
      }
      else if (base.family === "xiaohuanxiong") result = await withTimeout(() => xhxQuota(token, account.meta || {}));
      else if (base.family === "trae") result = await withTimeout(() => traeQuota(token, account.meta || {}));
      else if (base.family === "qoder") result = await withTimeout(() => qoderQuota(account, token));
      else if (base.family === "qwenwork") {
        const { qwenworkBalance } = await import("../../gateway/qwenwork.js");
        result = await withTimeout(() => qwenworkBalance(token, account));
      }
      else if (base.family === "officeace") {
        const { officeAceBalance } = await import("../../gateway/officeace.js");
        result = await withTimeout(() => officeAceBalance(token, { ...(account.meta || {}), accountId: account.id }));
        if (result.error) throw new Error(result.error);
      }
    else if (base.family === "dumate") {
        const { dumateBalance } = await import("../../gateway/dumate.js");
        result = await withTimeout(() => dumateBalance(token));
        if (result.error) throw new Error(result.error);
      }
      else if (base.family === "doubao") {
        // 豆包工作模式：POST /alice/commerce/sale/subscription/quota/summary/
        // total_amount 是带千分位的字符串，gateway 内部已剔除逗号并累加所有 window_limits
        const { doubaoWorkBalance } = await import("../../gateway/doubao-work.js");
        result = await withTimeout(() => doubaoWorkBalance(token, account.meta || {}));
        if (result.error) throw new Error(result.error);
      }
      else if (base.family === "lobsterai") {
        // ★ 2026-11-22 新增（独立审查 P1-3：端点表承诺了余额查询，
        //   但第一版没有这个分支 → 用户点「查额度」得到「暂不支持」，
        //   端点白实现了）。
        // 结构：data.creditItems[] + data.totalCreditsRemaining，
        // 每笔发放带 expiresAt（会过期）—— 余额页要能看出哪些快到期的。
        const { lobsteraiBalance } = await import("../../gateway/lobsterai.js");
        const { directFetch } = await import("../../net/direct-fetch.js");
        const b = await withTimeout(() => lobsteraiBalance(account, token, directFetch));
        result = {
          plan: "LobsterAI",
          credits: b.balance,
          total: b.total,
          quotas: buildLobsteraiQuotas(b),
          // 过期提醒：只保留前 5 条最早到期的
          ...(Array.isArray(b.expiring) && b.expiring.length
            ? { expiry: b.expiring.map((x) => ({ remaining: x.remaining, expiresAt: x.expiresAt })) }
            : {}),
        };
      }
      else if (base.family === "stepcode") {
        /**
         * StepCode（阶跃星辰桌面端）：/usage 用模型 key（Bearer），活动额度用账号会话。
         *
         * 降级边界全部在 gateway/stepcode.js::stepcodeQuota 内（任务书 §3.2）：
         *   · 会话缺失 → 只出 /usage 部分 + note，不抛错（额度页不能因会话问题把账号标坏）
         *   · /usage 404 → 只出活动额度 + note
         *   · 401/403 → 抛「凭证被拒绝」，走既有额度查询的鉴权失败语义
         * fetchFn 走登录作用域：账号绑了中继时与聊天 / 登录同一出口
         * （与 museweb / amazonquick 同一写法）。
         */
        const { stepcodeQuota } = await import("../../gateway/stepcode.js");
        const { loginFetchByRelayId } = await import("../../net/login-scope.js");
        const { mergeAccountMetaFields } = await import("../../accounts/store.js");
        const fetchFn = await loginFetchByRelayId(account.relayId);
        // getToken 的查询前续期可能刚落盘新会话（commitRefreshedCredential）：
        // 这里重读一次，避免 ensureStepcodeSession 拿着旧快照再刷一次（每次额度查询
        // 最多一次会话刷新，见任务书 §1-9 的「有界」约束）。
        const latest = (await readAccounts()).find((a) => a.id === account.id) || account;
        result = await withTimeout(() => stepcodeQuota({
          providerId: account.provider,
          account: latest,
          token,
          fetchFn: fetchFn || directFetch,
          // 锁内合并 meta：会话刷新 / 活动状态都只写各自键，不整账号覆盖
          persist: (patch) => mergeAccountMetaFields(account.id, patch),
        }));
      }
      else if (base.family === "museweb") {
        // 额度走 POST Server Action；账号绑定的中继对这条查询同样生效。
        const { fetchMuseWebQuota } = await import("../../gateway/museweb.js");
        const { loginFetchByRelayId } = await import("../../net/login-scope.js");
        const fetchFn = await loginFetchByRelayId(account.relayId);
        const q = await withTimeout(() => fetchMuseWebQuota(token, { fetchFn }));
        const musewebDetails = buildMuseWebCreditDetails(q);
        result = {
          plan: q.plan || "Muse",
          credits: musewebDetails.extraTokens.displayValue > 0 ? musewebDetails.extraTokens.displayValue : null,
          quotas: {
            // 每周配额（Muse 免费版按周重置）
            Weekly: {
              used: q.percentUsed ?? null,
              total: 100,
              remaining: q.remainingPercent ?? null,
              resetAt: q.resetsAt || null,
              note: q.resetText || null,
              percent: true,
            },
            ...(q.topupTotal > 0
              ? {
                  "Extra Tokens": {
                    used: q.topupTotal - q.topupBalance,
                    total: q.topupTotal,
                    remaining: q.topupBalance,
                    unit: "词元",
                    note: q.topupText || null,
                  },
                }
              : {}),
          },
          note: q.quotaStatus ? `quotaStatus=${q.quotaStatus}` : null,
          museweb: musewebDetails,
          /**
           * ★ 2026-11-20：显式声明单位是「词元」，不是积分。
           *
           * 此前这里没有 quotaUnit，只有 quotas["Extra Tokens"] 的**行级**
           * unit: "词元" —— 而 summarizeQuota 不读行级 unit，
           * 于是 summary.unit 是 undefined，被积分统计的单位闸门当成「积分」放行，
           * 充值包的词元余额差会以「积分」名义进饼图（审查实测复现）。
           *
           * 加在 result 顶层才会经 `if (result.quotaUnit) summary.unit = ...`
           * 传到 summary，被 NON_CREDIT_UNITS 挡下。
           */
          quotaUnit: "词元",
        };
      }
      else if (base.family === "amazonquick") {
        /**
         * Amazon Quick：POST {tenant_url}/integration/quick-work/qbs-event
         * （信封 path=profile/usage，参考 client.go:473-547）。
         *
         * ── 为什么走「登录作用域」而不是聊天中继
         *   额度查询是**一次性 HTTP**，不需要 WS 隧道，所以能经 HTTP 中继出网
         *   （与聊天不同，见 gateway/upstream.js 的 RELAY_UNSUPPORTED_PROVIDERS）。
         *   账号绑定的中继对这条查询同样生效：与 museweb / ollama 同一写法。
         *
         * ── 401/403 的处置
         *   fetchQuickUsage 带 authRejected 标记。这里**不**把它当成「上游没实现」，
         *   而是原样抛出 —— 面板要看到「凭据被拒」而不是「暂不支持」。
         *   续期与换号由聊天路径的 401 强刷负责，这里不做（额度查询不改账号状态）。
         */
        const { fetchQuickUsage, parseQuickQuota } = await import("../../gateway/amazonquick-usage.js");
        const { loginFetchByRelayId } = await import("../../net/login-scope.js");
        const fetchFn = await loginFetchByRelayId(account.relayId);
        const raw = await withTimeout(() => fetchQuickUsage({
          tenantUrl: account.meta?.tenantUrl,
          accessToken: token,
          surfaceType: account.meta?.surfaceType || undefined,
          fetchFn: fetchFn || directFetch,
        }));
        const parsed = parseQuickQuota(raw);
        if (!parsed) throw new Error("上游未返回可识别的额度字段（monthly / session / subscription）");
        result = buildQuickQuotaResult(parsed);
        // 原始快照留给账号卡（与登录时的 quickUsage 同一形状）
        result.quickUsage = { ...parsed, updatedAt: new Date().toISOString() };
      }
      else if (base.family === "capy") {
        /**
         * Capy（2026-11-24）：免费模型由**广告赞助**，上游没有额度接口。
         *
         * ★ 不打上游、不编数字：pricing 三项全 0 正是「免费」的判据（见
         *   gateway/capy.js::isFirstPartyModel），任何余额/百分比都是编的。
         *   这里只回答两件用户真正关心的事：这个号现在能不能用、为什么不要额度。
         *   · 设备隧道离线 → thread 模式派生不了子线程，请求会 503，必须显式提示
         *   · 有多少个免费模型可用 → freeModels 在登录时落到 meta
         */
        const { daemonStatusOf } = await import("./capy-daemon-service.js");
        const daemon = daemonStatusOf(account.id);
        const online = Boolean(daemon?.online);
        const daemonState = account.meta?.daemonState || {};
        const freeCount = Array.isArray(account.meta?.freeModels) ? account.meta.freeModels.length : null;
        result = {
          plan: "Capy · 广告赞助",
          // credits 留空：没有余额概念。summarizeQuota 见 credits 为空不会算出「余额 0」
          credits: null,
          quotas: {},
          quotaUnit: "广告赞助",
          note: online
            ? `免费广告模型${freeCount != null ? ` ${freeCount} 个` : ""} · 不消耗额度 · 设备隧道在线`
            : `设备隧道未连接${daemonState.lastError ? `（${daemonState.lastError}）` : ""} —— 发起对话前会自动重连；持续离线请重新登录`,
        };
      }
      else if (base.family === "opencode") {
        // opencode-zen 走 Zen 的按量付费口径（/zen/v1/usage）；opencode-go 的
        // 三档套餐（go/go-plus/go-teams）走 /zen/go/v1/usage，标签由 meta 区分。
        if (account.provider === "opencode-zen") {
          result = await withTimeout(() => opencodeQuota(token, { opencodePlan: "zen" }));
        } else {
          result = await withTimeout(() => opencodeQuota(token, account.meta || {}));
        }
      }
      else if (base.family === "opendesign") {
        // OpenDesign：聊天走 amr-link（API Key），额度/套餐走控制台 amr-api（需登录会话）。
        // 账号里没填会话时，gateway 会返回明确 error，这里原样抛给面板显示原因。
        const { opendesignUsage } = await import("../../gateway/opendesign.js");
        const data = await withTimeout(() => opendesignUsage({
          session: account.meta?.session,
          workspaceId: account.meta?.workspaceId,
          // 可选覆盖 UA（Cloudflare 的 UA 新鲜度启发式收紧时用）
          userAgent: account.meta?.odUserAgent,
        }), 12_000);
        if (data.error) throw new Error(data.error);
        const { quotas, credits } = buildOpenDesignQuotas(data);
        // note 合并成一条，避免后一个展开覆盖前一个（审计第 8 轮 #1）
        const notes = [];
        if (data.expiresAt) notes.push(`套餐到期：${String(data.expiresAt)}`);
        // 钱包余额到期 ≠ 套餐到期，文案必须分开（#2）
        if (data.walletExpiresAt) notes.push(`钱包余额到期：${String(data.walletExpiresAt)}`);
        if (data.walletBalanceUsd !== null && data.walletBalanceUsd !== undefined) {
          notes.push(`钱包余额 $${data.walletBalanceUsd}`);
        }
        if (Object.keys(quotas).length === 0) notes.push(data.note || "上游未返回可识别的用量字段");
        result = {
          plan: data.plan || "OpenDesign",
          credits,
          quotas,
          ...(notes.length ? { note: notes.join("；") } : {}),
        };
      }
      else if (base.family === "ollama") {
        const { ollamaBalance } = await import("../../gateway/ollama.js");
        const { loginFetchByRelayId } = await import("../../net/login-scope.js");
        const fetchFn = await loginFetchByRelayId(account.relayId);
        result = await withTimeout(() => ollamaBalance(token, { fetchFn: fetchFn || undefined }));
      }
      else if (base.family === "cline") {
        const { clineBalance } = await import("../../gateway/cline.js");
        result = await withTimeout(() => clineBalance(token, account.provider));
      }
      else if (base.family === "autoclaw") {
        const { autoclawBalance } = await import("../../gateway/autoclaw.js");
        result = await withTimeout(() => autoclawBalance(account.provider, token, account.meta || {}));
      }
      else if (base.family === "commandcode") {
        // /alpha/billing/credits（月度额度 + 滚动窗口）+ /alpha/billing/subscriptions
        // （套餐识别）；倍率随套餐自动从官方文档四页抓取（30 分钟缓存）。
        const { commandcodeBalance } = await import("../../gateway/commandcode.js");
        result = await withTimeout(() => commandcodeBalance(token));
        if (result.error) throw new Error(result.error);
      }
      else if (base.family === "teleagent") {
        result = {
          plan: "TeleAgent",
          credits: null,
          quotas: {},
          note: "TeleAgent 上游未公开余额接口；每日签到仍可执行",
        };
      }
      else if (base.family === "kuku") {
        const { kukuBalance } = await import("../../gateway/kuku.js");
        const data = await withTimeout(() => kukuBalance(token));
        if (data.error) throw new Error(data.error);
        // available=null（上游没回 totalPoint）时如实报错，不能落
        // 可用积分{total:0}——那会让 summarizeQuota 得出「余额 0」的假象
        //（用户报「积分显示不正常」）。
        if (data.available == null) throw new Error("KukuAI 上游未返回积分余额（登录态可能失效），请重新登录该账号");
        result = {
          plan: "KukuAI",
          credits: data.available,
          quotas: {
            // totalPoint 是「当前余额」（token 额度），上游不给总额度。
            // balance 显式标注：0 分也是有效读数，不是「查不到」。
            可用积分: { used: 0, total: data.available, balance: data.available, resetAt: null },
          },
        };
      }
      else if (base.family === "accio") {
        // Accio 只有已用百分比，没有绝对剩余量（credits=null，quota 卡显示 %）
        const { accioBalance } = await import("../../gateway/accio.js");
        const data = await withTimeout(() => accioBalance(token, account.provider));
        if (data.error) throw new Error(data.error);
        result = data;
      }
      else if (base.family === "codearts") {
        // 两份账（订阅统计 + 福利网关）并发读；查到「无福利档案」自动补注册再重查
        const { codeartsBalanceWithHeal, readCredential } = await import("../../gateway/codearts.js");
        const credential = readCredential(account);
        if (!credential) throw new Error("CodeArts 凭据缺失，请重新登录");
        result = await withTimeout(() => codeartsBalanceWithHeal(account, credential));
      }
      else if (base.family === "antigravity") {
        // 上游只给剩余比例（5h / weekly 两个窗口），没有绝对 token 数
        const { antigravityBalance } = await import("../../gateway/antigravity.js");
        const data = await withTimeout(() => antigravityBalance(token, account.meta || {}));
        if (data.error) throw new Error(data.error);
        result = data;
      }
      else if (base.family === "kimiwork") {
        // KimiWork：MembershipService/GetSubscription（www.kimi.com/apiv2，proto 逆向见 REVERSE.md §9）
        const { kimiworkBalance } = await import("../../gateway/kimiwork.js");
        result = await withTimeout(() => kimiworkBalance(token, account.meta || {}));
      }
      else if (["codex", "claude", "grok", "muse", "devin"].includes(base.family)) {
        // CPA 其余渠道：上游不提供独立的余额/配额查询端点（xAI 的用量走响应头，
        // Claude OAuth 无 balance API），额度以调用记录页的统计为准。
        result = {
          plan: "CPA 订阅",
          credits: null,
          quotas: {},
          note: "上游未公开余额接口；订阅额度以官方面板与调用记录为准",
        };
      }
      else if (base.family === "kimicode") {
        // KimiCode（Kimi Code 桌面端 / Kimi For Coding 订阅，2026-10-30 逆向）：
        //   GET /coding/v1/me     → user_level_name 档位
        //   GET /coding/v1/usages → usages.limit_5h / limit_7d / limit_month_total /
        //                           limit_month_code 各含 used_ratio + reset_time；
        //                           boosterWallet 是加油包（单位「分」）
        // 上游**只给比例**（used_ratio 0..1），没有绝对积分 → 全走百分比轴。
        const { kimiCodeQuota } = await import("../../gateway/kimi-coding.js");
        const data = await withTimeout(() => kimiCodeQuota(token, account.meta || {}));
        const quotas = {};
        for (const [label, win] of Object.entries(data.windows || {})) {
          const used = Math.min(100, Math.max(0, (Number(win.usedRatio) || 0) * 100));
          quotas[label] = {
            used: round2(used),
            total: 100,
            percent: true,
            resetAt: win.resetAt || null,
          };
        }
        // 加油包是真额度（有总数），单独一行；余额 0 也是有效读数。
        if (data.booster) {
          quotas["加油包"] = {
            used: Math.max(0, data.booster.total - data.booster.remaining),
            total: data.booster.total,
            remaining: data.booster.remaining,
            resetAt: null,
          };
        }
        result = {
          plan: data.plan,
          credits: null,
          quotas,
          ...(Object.keys(quotas).length === 0
            ? { note: "用量端点暂未返回窗口数据；模型列表经 /coding/v1/models 同步" }
            : {}),
          ...(data.profile?.nickname ? { detail: { nickname: data.profile.nickname } } : {}),
        };
      }
      else throw new Error("该 provider 暂不支持额度查询");

      // 「只报余额」的渠道额外累加消费流水，凑出真实总额度：
      //   total = 当前余额 + 累计消耗
      // 这样它们的「已用」不再是 0，也能参与比例统计。
      // 流水累加有本地缓存 + 增量游标（见 usage-ledger.js），不会每次翻几十页。
      //
      // Loomy 不在其中：它是**每日配额**渠道（每天刷回 5000），
      // 「余额 + 历史累计消耗」得到的分母是 68 万量级，与「今天还能用多少」
      // 毫无关系（旧实现正是这样把 Loomy 显示成 0%）。
      if (LEDGER_FAMILIES.has(base.family) && !DAILY_QUOTA_FAMILIES.has(base.family)) {
        const ledger = await cumulativeSpent(base.family, account, token);
        const spent = Number(ledger?.spent) || 0;
        const balance = Number(result.credits) || 0;
        if (spent > 0) {
          result.quotas = {
            ...(result.quotas || {}),
            累计消耗: { used: spent, total: spent, resetAt: null },
          };
          // 用「余额 + 累计消耗」作为总额度口径，交给 summarizeQuota 汇总
          result.totalsOverride = { remaining: balance, spent };
        }
      }

      // 统一口径：credits 一律是「剩余积分」，并由 quotas 自己算出来
      // （不再沿用各 provider 五花八门的算法，见 summarizeQuota 注释）。
      // 百分比渠道（percentMode）没有绝对积分数——credits 保持 null，
      // 页面按「剩余百分比」展示，不能把 87 这种百分比值冒充积分。
      // 前端两个页面都消费这两个字段，口径一致、数字与进度条同源。
      const summary = summarizeQuota(result.quotas, base.family, result.totalsOverride);
      if (result.quotaUnit) summary.unit = result.quotaUnit;
      if (result.museweb) {
        summary.displayKind = "museweb";
        summary.museweb = result.museweb;
      }
      const credits =
        summary.percentMode
          ? null
          : summary.hasTotal ? summary.remaining : (result.credits ?? null);
      const quotaExpiry = { ...quotaExpiryMeta(result.quotas), remaining: summary.remaining ?? null };
      if (JSON.stringify(account.meta?.quotaExpiry || null) !== JSON.stringify(quotaExpiry)) {
        account.meta = { ...(account.meta || {}), quotaExpiry };
        expiryDirty = true;
      }
      /**
       * 记录今天的积分快照（2026-11-20 新增，供额度页「今日积分消耗」饼图）。
       *
       * ── 五个条件全满足才记（少一个就会污染积分饼图）
       *   ① 不是百分比口径：percentMode 的 remaining 是 0..100 的比例，
       *      差分出来是「百分点」不是积分。
       *   ② 不是 museweb：它的「额度」是词元充值包 + 周配额百分比，
       *      没有积分概念。这条是**双保险** —— museweb 分支现在也显式设了
       *      `quotaUnit: "词元"`（条件 ③ 会挡），但 displayKind 更直接。
       *   ③ 单位是积分：`summary.unit` 来自 `result.quotaUnit`（本函数上方）。
       *      已知非积分单位见 NON_CREDIT_UNITS（USD / 词元 / tokens …）。
       *      ★ 注意：**非积分渠道必须显式设 quotaUnit 才会被挡**。
       *      museweb 曾经只给 quotas 的「行级」unit: "词元"，而 summarizeQuota
       *      不读行级 unit —— 于是 summary.unit 是 undefined 被当积分放行，
       *      充值包词元余额差漏进积分饼图（审查实测复现）。已在该分支补设
       *      `quotaUnit: "词元"`。新增非积分渠道时同样必须设顶层 quotaUnit。
       *   ④ remaining 是有限数。
       *   ⑤ 有实际读到的额度：空 quotas 的兜底 remaining=0 会让每个
       *      teleagent/codex/claude 账号都写一条「0 消耗」，纯属噪音。
       *
       * ── 为什么必须传 account.id
       *   快照按账号存。同 family 多账号（本机 2105 个 ollama、9 个 family 含
       *   多 provider）若只按 family 存一个槽，会算出「账号 A 余额 − 账号 B 余额」
       *   的假消耗（审查实测凭空造出 4700）。
       *
       * ── 失败不能影响额度页
       *   这是旁路统计，写盘失败只记日志，绝不能让整次额度查询报错。
       */
      const unitIsCredit = summary.unit === undefined || summary.unit === null
        || !NON_CREDIT_UNITS.has(String(summary.unit));
      const hasQuotaRows = result.quotas && Object.keys(result.quotas).length > 0;
      // museweb 双保险：它的额度是词元充值包 + 周配额百分比，没有积分概念。
      // 即使将来有人删掉 museweb 分支的 quotaUnit，这条也会挡住。
      const notTokenLedger = summary.displayKind !== "museweb";
      if (!summary.percentMode
        && unitIsCredit
        && notTokenLedger
        && hasQuotaRows
        && Number.isFinite(Number(summary.remaining))) {
        try {
          await recordCreditSnapshot(base.family, account.id, summary.remaining, {
            // Loomy 是每日配额渠道（每天刷回 5000）：余额回升属正常刷新，
            // 读取侧据此标记「每日额度」而不是当成充值。
            // 复用 DAILY_QUOTA_FAMILIES 而不是写死字符串 —— 将来新增每日渠道时
            // 这里会自动跟上，不会漏标。
            dailyReset: DAILY_QUOTA_FAMILIES.has(base.family),
          });
        } catch (e) {
          logWarn("credit", `记录积分快照失败（不影响额度查询）：${e?.message || e}`);
        }
      }
      return { ...base, ...result, credits, creditSummary: summary };
    } catch (err) {
      return { ...base, error: err.message || String(err) };
    }
  }));
  if (expiryDirty) {
    const patches = Object.fromEntries(accounts
      .filter((account) => account.meta?.quotaExpiry)
      .map((account) => [account.id, account.meta.quotaExpiry]));
    await mergeAccountsMeta(patches);
  }
  return results;
}
