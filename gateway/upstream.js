import { createHash, randomBytes, randomInt, randomUUID } from "node:crypto";
import { directFetch } from "../net/direct-fetch.js";
import { relayFetch } from "../relays/client.js";
import { resolveModel } from "../models/catalog.js";
import { selectAccount, selectAccountByUrgency, accountUrgencyAt, markAccountInvalid, listEnabledAccounts, orderByExpiryPriority, markAccountQuotaExhausted, dailyQuotaCooldownMs, quotaResetCooldownMs, isQuotaExhausted as isAccountQuotaExhausted } from "../accounts/selection.js";
import { mergeAccountsMeta } from "../accounts/store.js";
import { refreshExpiredQuotas } from "../server/services/quota-service.js";
import { refreshToken, canAutoRefresh, usesReloginRenewal, TOKEN_ONLY_REFRESH_PROVIDERS, refreshMeta } from "../accounts/refresh.js";
import { getProvider, headersFor, providerMeta } from "../accounts/providers.js";
import { getRelay } from "../store/relays-store.js";
import { runWithRelayFetch } from "../net/relay-scope.js";
import { isRelayRejection, relayRejectionHint, isLikelyOldRelayRejection } from "../relays/client.js";
import { findGroup } from "../store/groups-store.js";
import { resolveCustomModel, readCustomChannels } from "../store/custom-channels-store.js";
import {
  openAIToAnthropicRequest,
  anthropicToOpenAIResponse,
  AnthropicToOpenAIStream,
  stripCacheControlBuffer,
  applyAnthropicCacheControl,
  applySystemCacheControl,
  fillToolResultContent,
  normalizeToolUseInput,
  stripOrphanToolResults,
} from "../protocol/anthropic.js";
import { sanitizeToolPairing } from "./tool-pairing.js";
import { sanitizeDshBuffer } from "./dsh-sanitize.js";
import { fetchCodeBuddyWithChannelFallback } from "./codebuddy-compat.js";
import { getVerifyParam, CAPTCHA_HEADER, captchaEgressProxy, invalidateCaptchaPool } from "./captcha.js";
import { logError, logInfo, logWarn } from "./logbuf.js";
import { callCatpawChat } from "./catpaw.js";
import { callXiaohuanxiongChat } from "./xiaohuanxiong.js";
import { callLobsteraiChat, refreshLobsteraiToken } from "./lobsterai.js";
import { callCapyChat } from "./capy-chat.js";
import { callAmazonQuickChat } from "./amazonquick-chat.js";
import { callTraeChat, wrapTraeResponse } from "./trae.js";
import { wrapOpenDesignResponse } from "./opendesign-stream.js";
import { callQoderChat } from "./qoder.js";
import { callQwenworkChat } from "./qwenwork.js";
import { callDumateChat } from "./dumate.js";
import { callDoubaoWorkChat } from "./doubao-work.js";
import { callTeleagentChat } from "./teleagent.js";
import { callAutoclawChat } from "./autoclaw.js";
import { callStepcodeChat } from "./stepcode.js";
import { callKimiworkChat } from "./kimiwork.js";
import { callKimiCodeResponsesChat, kimiCodeMessagesUrl } from "./kimi-coding.js";
import { callClineChat } from "./cline.js";
import { callKukuChat, kukuSseToOpenAI } from "./kuku.js";
import { callMonkeycodeChat } from "./monkeycode.js";
import { callCommandcodeChat, commandcodeNdjsonToOpenAI } from "./commandcode.js";
import { callAccioChat } from "./accio.js";
import { isQuotaExhausted } from "./quota-marker.js";
import { callCodeartsChat } from "./codearts.js";
import { callAntigravityChat } from "./antigravity.js";
import { callOfficeAceChat } from "./officeace.js";
import { callOrcatermChat } from "./orcaterm.js";
import { callCodexChat } from "./codex.js";
import { callGrokChat } from "./grok.js";
import { callMuseChat } from "./muse.js";
import { callMuseWebChat } from "./museweb-chat.js";
import { callDevinChat } from "./devin.js";
import { routeZcodeUrl } from "./zcode-endpoint.js";

/**
 * 上游调用编排：
 * - 统一 OpenAI 内部请求形状；
 * - OpenAI 格式上游直接转发；Anthropic 格式上游（ZCode）做双向转换；
 * - 账号可绑定中继 / 出口 IP；
 * - 上游任何报错（不限状态码）都换号/换渠道重试：已知账号级失败（401/402/403/429/5xx）
 *   按各自冷却语义处理，其余一律视为请求级失败、不冷却只切换。
 */

/**
 * 首字节超时。2026-10-30 线上复盘：30s 会掐断「活着的慢上游」——
 * 小环熊 sn- 系列 TTFB 实测 78~80s、Kimi 长思考首字节 >30s，用户侧表现就是
 * 「deepseek-v4.1-flash 总断连」「KimiCode 调用不了」（request-log 里 502/504
 * 的 latency 恰好 30s 出头）。放宽到 120s，可用环境变量按部署调整（下限 5s）。
 */
const FIRST_BYTE_TIMEOUT_MS = (() => {
  const raw = Number(process.env.FIRST_BYTE_TIMEOUT_MS);
  if (Number.isFinite(raw) && raw >= 5_000) return raw;
  return 120_000;
})();
const MAX_ATTEMPTS = 4;
/**
 * CatPaw 上游（openresty）对请求体有大小限制，超限一律 413 + 整页 HTML——
 * 对同一请求是确定性失败：冷却账号没用（小请求体仍可用），重撞也没用，
 * 只会白占一个尝试槽位并把 nginx HTML 透传给客户端。超限直接跳过 catpaw 候选。
 * 上游未公布具体限值，按 openresty 常见 client_max_body_size 1m 留余量取 900KB。
 */
const CATPAW_MAX_BODY_BYTES = 900 * 1024;

/**
 * 构造续期用的 meta —— 实现已上移到 accounts/refresh.js 的 `refreshMeta`，
 * 这里只做 re-export 保持既有调用点不变。原先本地这份与 tasks-service /
 * account-maintenance / quota-service 里的写法各自为政，正是 CodeArts
 * 「两份 refresh token 副本只更新一份」的温床（2026-10-27 线上 STS5.1806）。
 */
export { refreshMeta };

/**
 * 401 后的强制续期（三条路径共用：单模型 / 分组 / 专用通道）。
 *
 * 返回值语义：
 *   · `{ accessToken }`  —— 续期成功，调用方用新 token 重试一次并回写
 *   · `{ invalid: true, message }` —— 凭据确定性失效（invalid_grant 等），
 *     调用方应标记账号失效并换号。这是**唯一**该把账号判死的情形。
 *   · `null` —— 续期失败但不确定失效（网络抖动、上游 5xx、没有续期能力）。
 *     调用方按原来的失败路径处理（冷却 + 换号），**不**标记账号失效。
 *
 * 为什么要区分 null 与 invalid：原来的代码把任何 401 都当成「账号失效」，
 * 于是一次上游抖动就能把健康账号永久停用。只有上游明确说「这个 refresh_token
 * 我不认了」才该判死。
 */
async function forceRefreshOn401(account, rt, accessToken, persistAccountPatch, refreshFetch = null) {
  try {
    const forced = await refreshToken(
      account.provider,
      rt,
      // 单测注入点：生产调用方不传（undefined → refreshToken 的严格直连默认值）。
      // 401 强刷路径要求真实打一次 OIDC /token，测试不能联网，所以这里留一个
      // 与适配器 openSocket 同类的注入参数（见 callChatUpstream 的说明）。
      typeof refreshFetch === "function" ? refreshFetch : undefined,
      refreshMeta(account, accessToken),
    );
    if (forced?.accessToken) {
      if (persistAccountPatch) await persistAccountPatch(account.id, forced);
      return forced;
    }
    return null;
  } catch (err) {
    if (err?.code === "credential_invalid") {
      return { invalid: true, message: err.message };
    }
    return null;
  }
}

/**
 * 401 已经无法通过续期挽回时，决定「判账号失效」还是「只冷却换号」。
 *
 * ── 为什么不能一律判失效 ────────────────────────────────────
 * 401 只说明「本次用的这个 token 不被接受」，它有两种完全不同的成因：
 *   · 凭据确定性失效（refresh_token 被吊销、账号被封）→ 重试无意义，该判失效
 *   · token 恰好过期 / 上游提前作废 / 刷新时上游抖动 → 账号是健康的，该冷却换号
 * 原来的代码把两者都按第一种处理，一次上游抖动就能把好账号钉成 credential_invalid，
 * 用户看到的就是「很多账号莫名失效，只能删掉重登」。
 *
 * ── 判据是「这个账号有没有可用来刷新的凭据」，不是「渠道支不支持刷新」──
 * 这里曾经写错过一次：用渠道能力（`canAutoRefresh`）判断，结果把一个
 * **没有 refresh_token** 的账号也当成「可挽回」，只冷却不判失效 —— 而它其实
 * 换不出新凭据，每次请求都要白撞一次 401。正确判据是账号自身的
 * `hasCredential`（有 refresh_token / 能重登 / orcaterm 有旧 token）：
 *   · 有 → 我们已经试过（或本来能试）刷新，失败多为临时，冷却保留账号
 *   · 没有 → 换不出新的，只能重新登录，判失效
 *
 * 确定性失效的情形在 `forceRefreshOn401` 里已被拦截（返回 invalid），
 * 走到这里的基本都是「刷不动」或「刷了还是 401」。
 *
 * @param {boolean} hasCredential 该账号是否具备可用来刷新的凭据
 */
export async function handleUnrecoverable401(account, hasCredential, opts, { evict, message }) {
  if (evict) evict();
  if (hasCredential) {
    // 有凭据却仍 401：当作临时失效，冷却后换号，保留账号
    setCooldown(account.id, REFRESHABLE_401_COOLDOWN_MS);
    logWarn(
      "gateway",
      `上游 401 且续期未成功：${account.id.slice(0, 12)}（账号保留，${REFRESHABLE_401_COOLDOWN_MS / 60_000} 分钟后重试）`
    );
  } else {
    // 没有可刷新凭据 → 换不出新的，只能重新登录。
    // 这条路径一定要留日志：先前它静默标记失效，用户只看到账号莫名消失、
    // 日志里查不到任何线索。现在至少能明确看到「因为 401 且无从续期」。
    await markAccountInvalid(account, opts.persistAccountPatch);
    setCooldown(account.id, 60_000);
    logWarn(
      "gateway",
      `上游 401 且账号无可续期凭据，已标记失效：${account.id.slice(0, 12)}（需重新登录）`
    );
  }
  return new UpstreamError(401, "upstream_auth", message);
}

/** 可续期渠道的 401 冷却时长（比不可续期的 60s 长一些，避免反复白打）。 */
const REFRESHABLE_401_COOLDOWN_MS = 5 * 60_000;
const SESSION_TTL_MS = 30 * 60 * 1000;

const cooldowns = new Map(); // accountId → untilMs
const sessions = new Map(); // sessionKey → { accountId, untilMs }
/**
 * 账号粘性（按「入站模型 + 供应商」而非会话 ID）。
 *
 * 为什么不复用 `sessions`：它用 `system + 首条 user` 的哈希做键，
 * 客户端换一轮对话、或 system 里带时间戳/目录树，键就变了 —— 粘性看起来"失效"，
 * 请求于是在同一分组的各个账号之间来回跳。实测日志里 acct-1336 / acct-89ac /
 * acct-db9 交替出现，正是这个现象。
 *
 * 这里按模型维度记住「当前用哪个账号、它的到期时刻」，切换判据是
 * 「出现了到期更早的账号」这个阈值事件（见 selectAccountByUrgency），
 * 与会话是否可识别无关。
 */
const sticky = new Map(); // `<model>|<providerIds>` → { accountId, provider, at }
const STICKY_MAX_ENTRIES = 500;

function isCooling(accountId) {
  const until = cooldowns.get(accountId);
  if (!until) return false;
  if (until <= Date.now()) {
    cooldowns.delete(accountId);
    return false;
  }
  return true;
}

/** 落盘冷却的持久层读取：meta.cooldownUntil 在未来 → 视为冷却中。兼容数字与 ISO 字符串。 */
function accountPersistCooling(account) {
  const raw = account?.meta?.cooldownUntil;
  const until = typeof raw === "number" ? raw : Date.parse(raw);
  return Number.isFinite(until) && until > Date.now();
}

/**
 * 上游**200109 / 临时限制**的冷却时长。
 *
 * ── 机制（2026-12-10 用三天的请求日志反推确认）───────────────────
 * 小浣熊的「检测到异常调用或非官方客户端访问，账号已临时限制使用，限制
 * 将在几小时后自动解除」并不是频率风控，而是**每账号每 5 小时窗口 50 次
 * 调用的额度**：窗口按东八区对齐 00/05/10/15/20 点。
 *
 * 实测证据（全部按东八区本地时间）：
 *   · 2026-12-02 桶 10:00–15:00 恰好 50 次 200，无 429；
 *   · 2026-12-04 桶 15:00–20:00 两个账号都在第 51 次请求拿到 429；
 *   · 2026-12-09 桶 20:00–01:00 三个账号分别在 48–50 次成功后被 429
 *     （差额是中途中断的 499，上游已开始生成、照计额度）。
 * 所以正确冷却不是固定 45 分钟，而是**到本窗口结束**：23:48 被限 → 01:00
 * 解禁（等 72 分钟），20:01 被限 → 最多等 5 小时；到点必然恢复，不需要试。
 *
 * 其它渠道的 200109 类文案仍按固定 45 分钟兜底（可用
 * FREELOAD_RISK_COOLDOWN_MINUTES 覆盖）。
 */
const RISK_CONTROL_COOLDOWN_MS = (() => {
  const minutes = Number(process.env.FREELOAD_RISK_COOLDOWN_MINUTES);
  return Number.isFinite(minutes) && minutes > 0 ? minutes * 60_000 : 45 * 60_000;
})();

/** 额度窗口长度（小时）。小浣熊实测为 5。 */
const QUOTA_WINDOW_HOURS = (() => {
  const hours = Number(process.env.FREELOAD_QUOTA_WINDOW_HOURS);
  return Number.isFinite(hours) && hours > 0 ? hours : 5;
})();

/**
 * 200109 的实际冷却。
 *
 * ── 2026-12-10/11 受控实验（两个账号）────────────────────────────
 * 慢速（6 次/分钟）打满 50 次后第 51 次 429；随后探测：
 *   +10m / +20m / +30m / +45m / +1h / +90m / +2h 全部 429
 *   （+90m 已跨过 01:00 的 5 小时桶边界，仍被锁 → 不是「到边界解封」）
 *   +5.08h 恢复 200
 * 即：50 次之后是一个约 5 小时的封禁，与「滚动 5 小时窗口」的预测
 * （最早一批请求在 +4.86h 老化）吻合。所以冷却直接给一个窗口长度（5h），
 * 不再等桶边界（那会在 01:00 白撞一次 429）。
 */
function riskCooldownMs(provider) {
  if (/xiaohuanxiong/i.test(String(provider || ""))) {
    return ACCOUNT_WINDOW_MS;
  }
  return RISK_CONTROL_COOLDOWN_MS;
}

/**
 * 每账号并发闸门（上游按「并发槽位」限流：实测约 5，超了返回短 429）。
 *
 * ── 为什么需要（2026-12-15 社区实测 + 本机观察）────────────────────
 * dsh-connect 的实测：同账号并发 1~5 全 200，6 起必现 429；串行再快也不触发。
 * 官方桌面端的 LLM 并发恒为 1，所以几乎不触发。客户端并行发工具调用时，
 * 粘性账号会同时挂多个请求，很容易越过 5 —— 那种 429 只冷却 5~30 分钟，
 * 看起来像「用着用着断一下」。
 *
 * 容量默认 4：给上游的 5 留一个余量（桌面端万一也开着）。
 * 只在**响应体读完/取消**时才归还槽位——流式请求在生成期间一直占着上游槽。
 * 兜底：超过 SLOT_MAX_HOLD_MS 未结束强制归还（防止没人消费的响应把槽占死）。
 * 0 = 关闭。
 */
const ACCOUNT_CONCURRENCY = (() => {
  const n = Number(process.env.FREELOAD_ACCOUNT_CONCURRENCY);
  return Number.isFinite(n) && n >= 0 ? n : 4;
})();
const SLOT_MAX_HOLD_MS = (() => {
  const n = Number(process.env.FREELOAD_SLOT_MAX_HOLD_SECONDS);
  return Number.isFinite(n) && n > 0 ? n * 1000 : 10 * 60_000;
})();
const SLOT_WAIT_MS = (() => {
  const n = Number(process.env.FREELOAD_SLOT_WAIT_SECONDS);
  return Number.isFinite(n) && n >= 0 ? n * 1000 : 30_000;
})();

const inflightByAccount = new Map(); // accountId → 当前占用槽数
const slotWaiters = new Map();        // accountId → [{ resolve, timer }]

function onceRelease(fn) {
  let done = false;
  return () => {
    if (done) return;
    done = true;
    fn();
  };
}

/** 占用一个槽；返回幂等的 release。容量 0 时返回空操作。 */
export function acquireAccountSlot(accountId, { signal = null } = {}) {
  const id = String(accountId || "");
  if (ACCOUNT_CONCURRENCY <= 0 || !id) return Promise.resolve(() => {});
  const current = inflightByAccount.get(id) || 0;
  if (current < ACCOUNT_CONCURRENCY) {
    inflightByAccount.set(id, current + 1);
    return Promise.resolve(onceRelease(() => releaseAccountSlot(id)));
  }
  return new Promise((resolve) => {
    const queue = slotWaiters.get(id) || [];
    const entry = { settled: false, timer: null };
    const settle = (release) => {
      if (entry.settled) return;
      entry.settled = true;
      if (entry.timer) clearTimeout(entry.timer);
      const idx = queue.indexOf(entry);
      if (idx >= 0) queue.splice(idx, 1);
      if (!queue.length) slotWaiters.delete(id);
      resolve(release);
    };
    if (SLOT_WAIT_MS > 0) {
      entry.timer = setTimeout(() => {
        // 等到超时也没腾出槽：放行（宁可短暂超并发，也不卡死客户端）。
        settle(() => {});
      }, SLOT_WAIT_MS);
      if (typeof entry.timer.unref === "function") entry.timer.unref();
    }
    entry.resolve = settle;
    queue.push(entry);
    slotWaiters.set(id, queue);
    if (signal) {
      const onAbort = () => settle(() => {});
      if (signal.aborted) onAbort();
      else signal.addEventListener("abort", onAbort, { once: true });
    }
  });
}

export function releaseAccountSlot(accountId) {
  const id = String(accountId || "");
  if (!id) return;
  const queue = slotWaiters.get(id);
  while (queue && queue.length) {
    const entry = queue[0];
    if (entry.settled) { queue.shift(); continue; }
    // 直接把槽转交给队首，计数不变。
    entry.resolve(onceRelease(() => releaseAccountSlot(id)));
    return;
  }
  const current = inflightByAccount.get(id) || 0;
  if (current <= 1) inflightByAccount.delete(id);
  else inflightByAccount.set(id, current - 1);
}

/** 当前占用槽数（测试用）。 */
export function accountSlotCount(accountId) {
  return inflightByAccount.get(String(accountId || "")) || 0;
}

/**
 * 把「槽位」挂到响应体的生命周期上：读完 / 取消 / 出错 / 超时都归还。
 * 响应体不存在（极少数空响应）时立即归还。
 */
export function holdSlotUntilBodyDone(response, release) {
  const done = onceRelease(release || (() => {}));
  const timer = setTimeout(done, SLOT_MAX_HOLD_MS);
  if (typeof timer.unref === "function") timer.unref();
  const finish = () => { clearTimeout(timer); done(); };
  if (!response || !response.body) { finish(); return response; }
  const reader = response.body.getReader();
  const body = new ReadableStream({
    async pull(controller) {
      try {
        const { done: eof, value } = await reader.read();
        if (eof) { finish(); controller.close(); return; }
        controller.enqueue(value);
      } catch (err) {
        finish();
        controller.error(err);
      }
    },
    cancel(reason) {
      finish();
      return reader.cancel(reason);
    },
  });
  return new Response(body, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
}

/** 风控类 429 的文案特征（小浣熊 200109 / 「临时限制使用」）。 */
const RISK_CONTROL_429_RE = /200109|临时限制使用|异常调用或非官方客户端访问/;

export function isRiskControl429(message) {
  return RISK_CONTROL_429_RE.test(String(message || ""));
}

/**
 * 单账号 5 小时窗口调用额度（2026-12-10 用三天日志反推）。
 *
 * ── 实测口径 ─────────────────────────────────────────────────────
 * 每个账号在 50 次调用后，第 51 次返回 429 / 200109（「限制将在几小时后
 * 自动解除」）。所有样本都是「正好 50 次后失败」，与快慢无关：
 *   · 12-02 10:12–10:50 打满 50 次，无 429（没有第 51 次）；
 *   · 12-04 17:13–17:52 打满 50 次，第 51 次 429；
 *   · 12-09 20:00–01:00 三个号各 50 次（含中断的 499），第 51 次 429。
 * 窗口长度 = 5 小时（滚动）。2026-12-11 受控实验：慢速（6 次/分钟）打满
 * 50 次后，+2h 仍 429、+5.08h 恢复；+90m 已跨过 01:00 的桶边界仍被锁，
 * 说明不是「到桶边界解封」，而是与最早一批请求老化（+4.86h）吻合的
 * 滚动 5 小时窗口。要调整用 FREELOAD_QUOTA_WINDOW_HOURS。
 *
 * ── 为什么按「预算」而不是「频率」拦 ─────────────────────────────
 * 频率闸门（如 6 次/分钟）挡不住 50 次/小时这种额度：6 次/分钟 = 360 次/小时。
 * 只有把「本窗口已用次数」记账、打满就把账号从候选池剔除，才能在上游
 * 拒绝之前把请求分给别的号。打满全池时返回 503「额度耗尽」，不再制造 429。
 */
const ACCOUNT_WINDOW_LIMIT = (() => {
  const n = Number(process.env.FREELOAD_ACCOUNT_WINDOW_LIMIT);
  return Number.isFinite(n) && n >= 0 ? n : 50;
})();
const ACCOUNT_WINDOW_MS = QUOTA_WINDOW_HOURS * 3_600_000;
const dispatchWindow = new Map(); // accountId → number[]（窗口内的派发时刻）

/** 该账号窗口内被派发了多少次（顺带清理过期样本）。 */
export function recentDispatchCount(accountId, now = Date.now(), windowMs = ACCOUNT_WINDOW_MS) {
  const list = dispatchWindow.get(accountId);
  if (!list || !list.length) return 0;
  const cutoff = now - windowMs;
  let keep = 0;
  while (keep < list.length && list[keep] < cutoff) keep += 1;
  if (keep) list.splice(0, keep);
  if (!list.length) { dispatchWindow.delete(accountId); return 0; }
  return list.length;
}

/** 记一次派发。 */
export function noteDispatch(accountId, now = Date.now()) {
  const list = dispatchWindow.get(accountId) || [];
  list.push(now);
  if (list.length > 2000) list.splice(0, list.length - 2000);
  dispatchWindow.set(accountId, list);
}

/** 该账号本窗口额度是否已打满（打满后不应再派发）。 */
export function overAccountBudget(accountId, now = Date.now()) {
  if (ACCOUNT_WINDOW_LIMIT <= 0) return false;
  return recentDispatchCount(accountId, now) >= ACCOUNT_WINDOW_LIMIT;
}

/**
 * 「无号可跳」账本：accountId → 该账号失败后**是否还有别的号能接**。
 *
 * ── 为什么需要（2026-11-24 用户反馈）──────────────────────
 * 用户原话：「只有一个号的时候重试也总这个号啊 而不是跳过」。
 * 冷却（cooldown）的唯一收益是**把请求让给同渠道的另一个账号**。
 * 一个渠道只有一个可用账号时，把它冷却 60 秒等于让这个模型整体停摆：
 * 期间所有请求秒返 503「暂无可用账号」，而实际上那个号可能早就恢复了。
 *
 * ★ 口径是「**此刻**还有没有别的可用号」，不是「账号总数」（2026-11-24 审查 P2）：
 *   渠道有 3 个号、2 个已在冷却或额度死 → 仅剩 1 个能接。此时冷却这最后一个，
 *   模型照样停摆 —— 与用户投诉同构。所以计数要剔除：
 *   · 冷却中的号（isCooling / 落盘 cooldownUntil）
 *   · 额度已明确耗尽的号（isAccountQuotaExhausted）
 *   · 停用 / 凭据失效
 *   只剩它自己一个「此刻能接」的号 → 不设短冷却。
 *
 * 所以冷却的**设置**处分流（见 setCooldown），而不是在候选过滤处逐个打补丁 —
 * 过滤点有直连/分组/自定义/专用通道多套，漏一处就复发。
 */
let noAlternateAccountIds = null;

function refreshSoloChannelAccounts(accounts) {
  if (!Array.isArray(accounts)) return;
  const available = (a) =>
    a &&
    a.id &&
    a.enabled !== false &&
    a.status !== "credential_invalid" &&
    !isCooling(a.id) &&
    !accountPersistCooling(a) &&
    !isAccountQuotaExhausted(a);
  const counts = new Map();
  for (const account of accounts) {
    if (!available(account)) continue;
    counts.set(account.provider, (counts.get(account.provider) || 0) + 1);
  }
  const next = new Set();
  for (const account of accounts) {
    if (!account?.id || account.enabled === false || account.status === "credential_invalid") continue;
    // 「此刻能接的号」里只剩它自己（或在更差的情况下一个都没有）→ 没有别的号可跳。
    // 已冷却/额度死的号本身也算「无号可跳」：它若再次失败，仍然没得换。
    const nowAvailable = available(account);
    if (!nowAvailable || counts.get(account.provider) === 1) next.add(account.id);
  }
  noAlternateAccountIds = next;
}

function isSoloChannelAccount(accountId) {
  return Boolean(noAlternateAccountIds?.has(accountId));
}

/**
 * 候选池过滤：把**额度已明确耗尽**的账号剔出本轮可用池（严格剔除，无回退）。
 *
 * ── 为什么必须有（2026-11-14 线上）────────────────────────────
 *   额度耗尽的账号 `quotaPriority` 早就判成 rank 3、排序时也排在最后，
 *   但 `available` 只筛 enabled / credential_invalid / 冷却 / 400，**从不看 rank**。
 *   于是死号长期留在池子里：其它成员恰好都在冷却时，请求就被送去打一次
 *   注定失败的调用 —— 线上实测 ollama（Weekly 额度 remaining=0）被分流过去，
 *   6 连 429「上游限流」，用户看到的就是「这个渠道不是没额度了吗，怎么还走它」。
 *
 * ★ 严格剔除、**不回退**（v2，同日修正）：第一版留了「全是死号就退回原池」的
 *   口子，部署后 ollama 在全冷却窗口仍然被试（6 次 429）—— 因为元数据是准的
 *   （上游真的拒绝），回退只会白打注定失败的调用，还让客户端在
 *   「429（试死号）」和「503（死号进冷却后）」之间来回震荡。
 *   现在死号一律不进池：全冷却窗口直接 503「暂无可用」，不再浪费上游调用。
 *
 * ★ 元数据错误的安全阀（为什么敢严格）：
 *   · 只认上游明确报出的 remaining <= 0；「到期时刻已过」只是没查成功，不算死号；
 *   · 只有 permanent 桶（且为 0）的账号不算死号 —— autoclaw-cn 元数据恒显示
 *     积分=0 但实测 14/14 成功，这种「只有永久桶」的号宁可放过不可误杀；
 *   · 过期元数据由每请求开头的 refreshExpiredQuotas 自动重查（额度重置后自愈）。
 *
 * ★ 判死口径**不复查 quotaPriority 的 rank**（2026-11-14 二修，线上事故）：
 *   第一版 isQuotaExhausted 复用 rank>=3，把 zcode-bigmodel 的健康号误判成死号
 *   （套餐桶 remaining 恒 0 → monthly 闸门 rank 3，但 5 小时窗口/周限额都还剩
 *   2.4 万+），glm-5.3-flash 分组 sticky 成员被踢光，全组 503「暂无可用成员」。
 *   现在 selection.js 的 isQuotaExhausted 是独立的「明确耗尽」判据，见其注释。
 */
function excludeQuotaDead(pool) {
  return pool.filter((account) => !isAccountQuotaExhausted(account));
}

/**
 * 长冷却落盘（2026-11-12 重启风暴复盘）：
 *
 * cooldowns 是进程内存 Map —— 「冷却至次日」的日额度冷却在重启后直接消失，
 * 所有死号被放回候选池，被并发重连的客户端重撞一轮（16:10:23 重启后 17 秒内
 * 连续 6 条最终失败透传客户端，就是这么来的）。≥5 分钟的冷却（日额度、
 * 403/凭据类、重置型）同时写入 meta.cooldownUntil，重启后经
 * accountPersistCooling() 恢复；60s 内的短冷却不落盘（重启重撞一次代价可接受，
 * 避免高频写 accounts.json）。
 */
const PERSIST_COOLDOWN_MIN_MS = 5 * 60_000;
let cooldownPersister = null;
export function setCooldownPersister(fn) {
  cooldownPersister = fn;
}
function persistCooldown(accountId, untilMs) {
  if (!cooldownPersister) return;
  try {
    Promise.resolve(cooldownPersister(accountId, untilMs)).catch(() => { /* 落盘失败不影响本次冷却 */ });
  } catch {
    /* 同上 */
  }
}

/**
 * 单号渠道的**连败退避**（2026-11-24 审查 P1）。
 *
 * ── 为什么不能完全取消冷却 ────────────────────────────────
 * 单号渠道不设短冷却后，上游持续 529/挂死时每个请求都会真打一次上游：
 * 若上游是快速 529，只是白打一次；若上游**挂死**，每个请求都会阻塞到
 * FIRST_BYTE_TIMEOUT（120s）才失败 —— 客户端从「秒返 503」退化成
 * 「等满超时」。这比停摆更糟，且对上游是持续加压。
 *
 * ── 折中 ────────────────────────────────────────────────
 * 第一次失败仍然不冷却（用户要的语义：唯一账号立刻可重试）；
 * **同一账号连续失败达到阈值**才短冷却一次做退避，成功即清零。
 * 这样「偶发 529 一次就好」不再停摆，而「上游真的挂了」也不会被
 * 每请求重打一遍。
 *
 * 阈值取 3：一次失败可能是抖动，连续 3 次说明上游确实不可用。
 * 退避时长复用调用方给的 ms（通常 60s；带 retry-after 时用上游信号）。
 */
const SOLO_FAILURE_BACKOFF_THRESHOLD = 3;
const soloFailureStreak = new Map();

/** 成功响应后清零连败计数（与 cooldowns.delete 同位置调用）。 */
function clearSoloFailureStreak(accountId) {
  soloFailureStreak.delete(accountId);
}

/** 单号账号失败一次：返回 true 表示已达阈值、应当真的冷却退避。 */
function noteSoloFailure(accountId) {
  const next = (soloFailureStreak.get(accountId) || 0) + 1;
  if (next < SOLO_FAILURE_BACKOFF_THRESHOLD) {
    soloFailureStreak.set(accountId, next);
    return false;
  }
  soloFailureStreak.delete(accountId);
  return true;
}

function setCooldown(accountId, ms) {
  if (ms <= 0) return;
  // ── 单号渠道不冷却（2026-11-24 用户反馈）──────────────────
  // 「只有一个号的时候重试也总这个号啊 而不是跳过」—— 冷却的唯一收益是
  // 把请求让给同渠道的另一个账号。渠道只有一个可用账号时没有「另一个号」，
  // 冷却只会让该模型整体停摆（glm-5.4 实测：529 一次 → 60s 内所有请求秒返
  // 503）。所以在**设置**处拦截，覆盖直连/分组/自定义/专用通道全部路径。
  // 额度级长冷却（402/日额度）例外：那是「明确耗尽」，重启后仍需靠落盘
  // meta.cooldownUntil 拦住死号重撞，故仍照常记录。
  // 连败退避：连续失败达阈值的仍需冷却一次，防止上游挂死时每请求阻塞到超时。
  if (ms < PERSIST_COOLDOWN_MIN_MS && isSoloChannelAccount(accountId) && !noteSoloFailure(accountId)) {
    logInfo("gateway", `单号渠道不冷却：${String(accountId).slice(0, 12)}（该渠道无别的号可跳，冷却只会让模型停摆）`);
    return;
  }
  const until = Date.now() + ms;
  cooldowns.set(accountId, until);
  if (ms >= PERSIST_COOLDOWN_MIN_MS) persistCooldown(accountId, until);
}

/** 成功响应后清掉残留的落盘冷却（额度提前恢复/人工处理后，不必等时间戳自然过期）。 */
async function clearPersistedCooldown(account, opts) {
  if (account?.meta?.cooldownUntil && opts?.persistAccountPatch) {
    try {
      await opts.persistAccountPatch(account.id, { metaPatch: { cooldownUntil: null } });
    } catch {
      /* 清理失败不影响本次成功 */
    }
  }
}

/**
 * 会话粘性键：优先 conversation_id，否则 system + 首条 user 的哈希。
 * system 正文可能是字符串，也可能是带 cache_control 的 parts 数组，统一取文本，
 * 否则 String(数组) 会退化成 "[object Object]"，不同会话算出同一个键。
 */
function sessionKeyFrom(bodyBuffer) {
  try {
    const body = JSON.parse(bodyBuffer.toString("utf8"));
    if (body?.conversation_id) return `c:${body.conversation_id}`;
    const messages = Array.isArray(body?.messages) ? body.messages : [];
    const textOfContent = (content) => {
      if (typeof content === "string") return content;
      if (Array.isArray(content)) return content.map((part) => part?.text || "").join("");
      return "";
    };
    const system = messages.filter((m) => m?.role === "system").map((m) => textOfContent(m.content)).join("\n");
    const firstUser = messages.find((m) => m?.role === "user");
    const userText = textOfContent(firstUser?.content);
    if (!system && !userText) return null;
    return `h:${createHash("sha256").update(`${system}\n${userText}`).digest("hex").slice(0, 24)}`;
  } catch {
    return null;
  }
}

/** 读取客户端已经携带的 ZCode 会话 ID；Node 入站头名已归一小写。 */
export function readClientSessionId(headers) {
  const raw = headers?.["x-session-id"];
  const value = Array.isArray(raw) ? raw[0] : raw;
  return String(value || "").trim() || null;
}

/**
 * ZCode 上游按 x-session-id 做缓存会话亲和：优先透传客户端值，缺失时按
 * 账号+会话稳定派生。无法识别会话时也只在本轮请求内随机，401 重试不换 ID。
 */
export function resolveZcodeSessionId(explicitId, sessionKey, accountId) {
  const explicit = String(explicitId || "").trim();
  if (explicit) return explicit;
  if (!sessionKey) return randomUUID();
  const h = createHash("sha256").update(`zcode-session:${accountId}\n${sessionKey}`).digest("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

/**
 * CodeBuddy / WorkBuddy 的 WAF 需要会话身份头；缺失时会被判成
 * 11128「unapproved channel」。X-Conversation-ID 按会话稳定派生，
 * 请求 ID 每次调用随机。
 *
 * `X-Root-Request-ID` 与 `X-Conversation-Request-ID` **同值**（不是各自新生成）。
 *
 * `X-Conversation-Prompt-Cache-Key` 是**费用开关**：同一段 8k token 前缀，
 * 不带该键 `prompt_cache_hit_tokens=0, credit≈0.34`；带上 `hit=7808,
 * credit≈0.02` —— 费用降约 17 倍。
 *
 * **uid 是硬隔离因子**：两个账号共用同一个 cache key 会命中**另一个账号**的
 * 前缀缓存——不只是计费错乱，更是对话内容泄露。因此键里必须带账号 uid；
 * 取不到 uid 时宁可不带这个键（退回无缓存），也不能退化成跨账号共用。
 */
export function codebuddyConversationHeaders(sessionKey, accountMeta = {}, accessToken = "", domain = "") {
  const meta = accountMeta && typeof accountMeta === "object" ? accountMeta : {};
  let claims = {};
  try {
    const part = String(accessToken || "").split(".")[1];
    if (part) claims = JSON.parse(Buffer.from(part.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"));
  } catch {
    claims = {};
  }
  const uid = String(meta.uid || meta.userId || claims.sub || "").trim();
  const hash = sessionKey
    ? createHash("sha256").update(sessionKey).digest("hex")
    : randomBytes(16).toString("hex");
  const conversationId = `${hash.slice(0, 8)}-${hash.slice(8, 12)}-4${hash.slice(13, 16)}-a${hash.slice(17, 20)}-${hash.slice(20, 32)}`;
  const conversationRequestId = createHash("sha256").update(`wb-conversation-request:${sessionKey || conversationId}`).digest("hex").slice(0, 32);
  const requestId = randomBytes(16).toString("hex");
  const headers = {
    "X-Conversation-ID": conversationId,
    "X-Conversation-Request-ID": conversationRequestId,
    "X-Root-Request-ID": conversationRequestId,
    "X-Conversation-Message-ID": requestId,
    "X-Request-ID": requestId,
    "X-Agent-Intent": "craft",
    "X-Agent-Runtime": "local-agent",
    "X-Agent-Type": "main",
    "X-IDE-Type": "CLI",
    "X-IDE-Name": "WorkBuddy",
    "X-IDE-Version": "5.9.3",
    "X-Private-Data": "true",
  };
  const enterpriseId = String(meta.enterpriseId || claims.enterprise_id || "").trim();
  const idSource = String(meta.idSource || claims.id_source || "").trim();
  const authMethod = String(meta.authMethod || claims.method || claims.auth_method || "").trim();
  if (uid) {
    headers["X-User-Id"] = uid;
    const uidPart = createHash("sha256").update(uid).digest("hex").slice(0, 8);
    headers["X-Conversation-Prompt-Cache-Key"] = `wb2a-${uidPart}-${conversationId}`;
    if (enterpriseId || idSource || authMethod) {
      const identity = { uin: uid };
      if (enterpriseId) identity.owner_uin = enterpriseId;
      if (idSource) identity.id_source = idSource;
      if (authMethod) identity.token_source = authMethod;
      headers["X-Userinfo"] = Buffer.from(JSON.stringify(identity)).toString("base64");
    }
  }
  if (enterpriseId) headers["X-Enterprise-Id"] = enterpriseId;
  if (idSource) headers["X-Id-Source"] = idSource;
  if (authMethod) headers["X-Auth-Method"] = authMethod;
  if (domain) headers["X-Domain"] = String(meta.domain || domain);
  return headers;
}

/**
 * 组装 Anthropic 形上游的出站体。
 *
 * ── 为什么优先用**原始**客户端体 ────────────────────────────
 * Anthropic 前缀缓存按**逐字节前缀**匹配。网关内部的 anthropic→openai→anthropic
 * 往返会重排消息（最典型：客户端原样发的一条 `user:[tool_result, text]` 被拆成
 * `user:[tool_result]` + `user:[text]` 两条），字节与客户端原始请求不同 →
 * 即便共用同一 key/user_id、共享上游缓存命名空间，也**永远读不到那份缓存**
 * （实测 cache_creation_input_tokens 恒 0，只偶尔撞上别人的条目）。
 * 上游实测 zcode-api 的 `translateAnthropicToOpenAI=false` 正是原样透传，
 * 因此稳定 95%+。
 *
 * 拿到原始体时只做最小必要处理：替换 model、强制 stream、按需补缓存断点 +
 * metadata.user_id。拿不到（OpenAI 入站 / 无原始体）才退回往返重建。
 */
function buildAnthropicUpstreamBody({ rawAnthropicBuffer, bodyBuffer, modelId, provider, account }) {
  let body = null;
  if (rawAnthropicBuffer) {
    try {
      const parsed = JSON.parse(rawAnthropicBuffer.toString("utf8"));
      // 仅当确实是 Anthropic 形（有 messages 且是 anthropic 的 system 形态）才透传
      if (parsed && Array.isArray(parsed.messages)) {
        body = parsed;
      }
    } catch {
      body = null;
    }
  }
  if (body) {
    body.model = modelId;
    body.stream = true;
    delete body.x_anthropic_thinking; // 内部承载字段不下发
    fillToolResultContent(body); // Kimi 等上游必填 tool_result.content（见函数注释）
    normalizeToolUseInput(body); // 字符串 tool_use.input 对严格上游直接 400（见函数注释）
    stripOrphanToolResults(body); // 客户端裁剪历史留下的孤儿 tool_result，Kimi 直接 400
    if (provider.chat?.anthropicApplyCacheControl) {
      applyAnthropicCacheControl(body, {
        userId: account?.meta?.userId || account?.meta?.uid || account?.id || "",
      });
      applySystemCacheControl(body);
    }
    return body;
  }
  let openaiBody;
  try {
    openaiBody = JSON.parse(bodyBuffer.toString("utf8"));
  } catch {
    throw new UpstreamError(400, "bad_request", "请求体不是合法 JSON");
  }
  const anthropicBody = openAIToAnthropicRequest(
    { ...openaiBody, model: modelId },
    {
      forceStream: true,
      applyCacheControl: provider.chat?.anthropicApplyCacheControl === true,
      cacheUserId: account?.meta?.userId || account?.meta?.uid || account?.id || "",
    }
  );
  anthropicBody.model = modelId;
  anthropicBody.stream = true;
  stripOrphanToolResults(anthropicBody); // OpenAI→Anthropic 重建体同样清孤儿 tool_result
  if (provider.chat?.anthropicApplyCacheControl) applySystemCacheControl(anthropicBody);
  return anthropicBody;
}

function nextDayFourAm(now = Date.now()) {
  const date = new Date(now);
  const target = new Date(date);
  target.setHours(4, 0, 0, 0);
  if (target.getTime() <= now) target.setDate(target.getDate() + 1);
  return target.getTime() - now;
}

function retryAfterMs(res, fallback = 60_000) {
  const raw = res.headers.get("retry-after");
  if (!raw) return fallback;
  const seconds = Number(raw);
  if (Number.isFinite(seconds) && seconds > 0) return Math.min(seconds * 1000, 10 * 60_000);
  const date = new Date(raw).getTime();
  return Number.isFinite(date) ? Math.max(1000, Math.min(date - Date.now(), 10 * 60_000)) : fallback;
}

/**
 * 文案指向账号额度耗尽（部分渠道用 400/404 等承载「积分/余额不足」）时按 402 语义处理。
 *
 * 只收「明确表示已用尽」的措辞，**刻意不收** rate limit 类：
 * 实测 rate limit exceeded / too many requests / you have exceeded your
 * request limit 都不会命中本正则，避免把短时限流误判成锁到次日。
 * 新增分支前请先确认它不会匹配限流文案（tests/ 里有对应守卫）。
 */
const QUOTA_TEXT_RE =
  /积分.{0,8}(不足|用完|耗尽)|余额.{0,8}(不足|用完|耗尽)|额度.{0,10}(不足|用完|耗尽|上限)|insufficient\s+(quota|balance|credit|points?)|quota\s+(exceeded|exhausted)|out\s+of\s+(credits?|quota|points?)/i;

/**
 * 哪些渠道的 429 表示「额度用完」而不是「短时限流」。
 *
 * ── 为什么只限 CodeBuddy ─────────────────────────────────
 * 用户实测：只有 CodeBuddy 是这样的 —— 它的 429 是当日额度烧完了，
 * 冷却到额度重置前重试都没用。其它渠道（GLM 官方、DeepSeek、Trae…）
 * 的 429 多数是真·限流，过几十秒就好，按 retry-after 处理才对。
 *
 * 所以这里用**渠道白名单**，不做全局文案猜测 —— 避免把别家的
 * 短时限流误判成「锁到明天」，那会造成账号利用率无故下降。
 */
const QUOTA_429_PROVIDERS = /^codebuddy/i;

/**
 * 该账号的 429 是否应按「额度用完」处理（而不是短时限流）。
 *
 * 判据优先级：
 *   1. 适配器显式标记（QUOTA_EXHAUSTED_HEADER 响应头 / err.quotaExhausted）
 *      —— 它比编排层更清楚上游那句话的含义，见 gateway/quota-marker.js
 *   2. 渠道白名单（QUOTA_429_PROVIDERS）：目前只有 CodeBuddy 的 429 是
 *      额度用完，其它渠道多为真·限流，按 retry-after 处理才对。
 *      不做全局文案猜测，避免把短时限流误判成「锁到明天」而白白降低利用率。
 *
 * @param {object} account
 * @param {Response} [res] 上游响应
 * @param {Error} [err] 抛错路径下的错误对象
 */
function isQuotaExhaustion429(account, res = null, err = null) {
  if (isQuotaExhausted(res, err)) return true;
  return QUOTA_429_PROVIDERS.test(String(account?.provider || ""));
}

/**
 * 429 额度用完时的冷却时长：按该号**自己的**额度重置时间，不写死。
 *
 * CodeBuddy 的重置时间每个号、每个包都不一样（实测：
 * Monthly 到 11-30，Bonus Pack 1 到次日 08:54，Bonus Pack 2 到后天 09:58…），
 * 所以用 quotaResetCooldownMs 取最近的将来重置点，
 * 而不是统一「次日 04:00」。
 */
function quotaExhaustedCooldownMs(account) {
  return quotaResetCooldownMs(account, nextDayFourAm());
}

/**
 * 从 400 文案里识别「改参数就能过」的确定性错误（2026-10-30 线上复盘）：
 *   · max_tokens 超上限：`supports at most 131072 completion tokens` /
 *     `field MaxTokens invalid, should be in [1, 16384]` —— 客户端（各家 CLI）
 *     常发 262144 / 99999999，上游逐模型上限不同，只有报错时才知道；
 *   · reasoning_effort 非法：上游枚举 none/low/medium/high，ZCode thinkingLevel=max
 *     会透传 "max"。约定映射 max → high。
 * 返回补丁 { maxTokens?, reasoningEffort? }；识别不了返回 null（维持换号语义）。
 * 只在这两类明确可修时重发一次，避免把真正的坏请求放大成重试风暴。
 */
export function paramFixFrom400(message) {
  const text = String(message || "");
  const fix = {};
  const mt = text.match(/supports at most (\d+) completion/i)
    || text.match(/should be in \[1,\s*(\d+)\]/i);
  if (mt) fix.maxTokens = Number(mt[1]);
  if (/reasoning_effort/i.test(text)) {
    const allowed = [...text.matchAll(/'(none|low|medium|high)'/gi)].map((m) => m[1]);
    fix.reasoningEffort = allowed.includes("high") ? "high" : (allowed[allowed.length - 1] || "high");
  }
  return fix.maxTokens || fix.reasoningEffort ? fix : null;
}

/** 按 400 补丁改写出站体（只在字段真的需要改时返回新 Buffer，否则 null）。 */
export function applyParamFixToBody(buffer, fix) {
  if (!fix || !Buffer.isBuffer(buffer)) return null;
  try {
    const body = JSON.parse(buffer.toString("utf8"));
    let changed = false;
    if (fix.maxTokens && Number(body.max_tokens) > fix.maxTokens) {
      body.max_tokens = fix.maxTokens;
      changed = true;
    }
    if (fix.reasoningEffort && body.reasoning_effort && body.reasoning_effort !== fix.reasoningEffort) {
      body.reasoning_effort = fix.reasoningEffort;
      changed = true;
    }
    return changed ? Buffer.from(JSON.stringify(body), "utf8") : null;
  } catch {
    return null;
  }
}

/** 读取上游错误响应的可读文案（供换号前的 lastError 与额度文案嗅探）；读不出退回 fallback。 */
async function upstreamErrorMessage(res, fallback) {
  try {
    const text = await res.text();
    if (!text) return fallback;
    try {
      const json = JSON.parse(text);
      return json?.error?.message || json?.message || text.slice(0, 200);
    } catch {
      return text.slice(0, 200);
    }
  } catch {
    return fallback;
  }
}

/**
 * 上游错误。除了 status/code/message，还可以带**诊断上下文**。
 *
 * ── 为什么要带上下文（2026-11-05）────────────────────────────
 * 调用记录（request-log.jsonl）此前对失败请求只写 `provider: null`、
 * `accountId: null`、`family: null` —— 因为错误抛到 messages-server 时，
 * 那里根本不知道是哪个账号/渠道失败的。结果排查「某个 429 是哪个渠道
 * 报的」只能靠猜。
 *
 * 现在让错误自带这些字段：抛错的地方（upstream.js 的各分支）知道账号，
 * 记日志的地方（messages-server / inbound-server）把它们写进记录。
 * 这是纯诊断用途，不影响错误处理逻辑。
 */
export class UpstreamError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
    // 诊断上下文：由抛错处按需填充（见 withUpstreamContext）
    this.diagnostic = null;
  }
}

/**
 * 给错误补上「是哪个账号/渠道/分组失败的」。
 *
 * 语义：**传了值就覆盖，没传保留旧值**（`context.x ?? err.diagnostic?.x`）。
 *
 * 为什么是这个语义而不是「只填第一次」：错误在循环里被反复赋值
 * （`lastError = ...`），**最后一次**才是真正抛出给客户端的那次，
 * 也就是用户看到的那条。所以谁最后失败就记谁。
 * 反过来，同一对象若被重复补充（比如先记账号、再补分组），
 * 没传的字段会保留，不会因为补一次就丢一半信息。
 */
export function withUpstreamContext(err, context) {
  if (!(err instanceof UpstreamError)) return err;
  err.diagnostic = {
    family: context.family ?? err.diagnostic?.family ?? null,
    provider: context.provider ?? err.diagnostic?.provider ?? null,
    channelName: context.channelName ?? err.diagnostic?.channelName ?? null,
    accountId: context.accountId ?? err.diagnostic?.accountId ?? null,
    accountLabel: context.accountLabel ?? err.diagnostic?.accountLabel ?? null,
    groupName: context.groupName ?? err.diagnostic?.groupName ?? null,
    relayId: context.relayId ?? err.diagnostic?.relayId ?? null,
    model: context.model ?? err.diagnostic?.model ?? null,
  };
  return err;
}

/**
 * 哪些渠道**不能**把聊天整体压进中继作用域，即使账号绑了中继。
 *
 * ── MonkeyCode（monkeycode / monkeycode-intl）────────────────────
 * 它的对话是「HTTP 建任务 + WebSocket 挂任务流」两段式：
 *   ① POST /api/v1/users/tasks        （HTTP，可经中继）
 *   ② WS   /api/v1/users/tasks/stream （WebSocket，中继转发不了）
 * `ws` 客户端不受 fetch 作用域管辖，所以任务流**必定直连**。
 * 若只把 ① 压进中继，上游会看到同一任务的两个连接来自两个出口 IP——
 * 这是典型的风控特征，轻则任务流被拒，重则整个账号被标记。
 * 因此该渠道强制直连，中继绑定对它不生效（配置项保留，不改用户数据）。
 *
 * ── MuseWeb（museweb）────────────────────────────────────────────
 * 走 Noise_XX 长连接 + 自建 WS，出网由 callMuseWebChat 内部按
 * account.relayId 解析 SOCKS（gateway/museweb-chat.js:305）。它要的是
 * **SOCKS 隧道**而不是 HTTP 中继：HTTP 中继只能转发一次性请求，撑不起
 * 长连接。这里不再套一层 HTTP 作用域，否则会把它内部的 socks 选择覆盖成
 * 一个必定失败的 HTTP 通道。
 *
 * ── Amazon Quick（amazonquick）─────────────────────────────────
 * 对话是 **WebSocket 长连接**（AWS EventStream 二进制帧），和 museweb 一样
 * 要的是 **SOCKS 隧道**而不是 HTTP 中继 —— HTTP 中继只能转发一次性请求，
 * 撑不起 WS 升级。出网由 callAmazonQuickChat 内部按 account.relayId 解析
 * （gateway/amazonquick.js::resolveWsTransport），这里不套 HTTP 作用域，
 * 否则会把「账号绑的是 HTTP 中继」这件事变成一次静默直连（上游会看到两个
 * 出口 IP，与 monkeycode 同一风控风险）。绑定 HTTP 中继时通道内**如实报错**。
 *
 * ── Qoder（qoder-cn / qoder-intl）——凭据会随聊天外泄────────────
 * `callQoderChat` 把 **refresh_token 明文**放进 identity，再整体 AES 加密
 * 后塞进每次聊天请求的 `cosy-user` / `authorization` 头
 * （gateway/qoder.js:127-141、:334）。这是上游自身的协议形态，改不了。
 * 也就是说：**Qoder 的每一条聊天请求都携带长期 refresh_token**。
 * 一旦压进中继，中继机器（或任何一个能读到中继日志的人）拿到它就能自行
 * 换取新 token 接管账号——这与「refresh_token 绝不经过中继」是同一级别的
 * 风险，只是泄露载体从续期请求变成了聊天请求。
 * 而 Qoder 的网关（gateway.qoder.com.cn / api1-3.qoder.sh）国内本就可达，
 * 走中继的收益远小于凭据外泄的代价，故强制直连。
 */
const RELAY_UNSUPPORTED_PROVIDERS = new Set([
  "monkeycode",
  "monkeycode-intl",
  "museweb",
  "amazonquick",
  "qoder-cn",
  "qoder-intl",
]);

function isRequestDisconnected(req) {
  if (!req) return false;
  if (req.aborted === true) return true;
  // Node IncomingMessage 读完请求体后 req.complete=true 且 req.destroyed 会变成 true，
  // 此时底层 TCP/响应流仍活着；只有 socket/res 也断开才是真正的客户端断连。
  if (req.complete === true) {
    if (req.res?.destroyed && !req.res?.writableFinished) return true;
    if (req.socket?.destroyed) return true;
    return false;
  }
  return req.destroyed === true;
}

/**
 * 把入站 IncomingMessage（requestAborted）转成可清理的 AbortController。
 * 每次上游尝试结束必须调 `dispose()` 摘掉 `close` 监听，避免长循环重试或并发下泄漏。
 */
function bindClientAbort(requestAborted) {
  const controller = new AbortController();
  const isDisconnected = () => Boolean(controller.signal.aborted || isRequestDisconnected(requestAborted));
  const abortTarget = (requestAborted?.complete === true && requestAborted?.socket && typeof requestAborted.socket.on === "function")
    ? requestAborted.socket
    : requestAborted;
  let onClose = null;
  if (requestAborted) {
    if (isRequestDisconnected(requestAborted)) {
      controller.abort(new DOMException("Client disconnected", "AbortError"));
    } else if (typeof abortTarget?.on === "function") {
      onClose = () => {
        if (abortTarget !== requestAborted || isRequestDisconnected(requestAborted)) {
          controller.abort(new DOMException("Client disconnected", "AbortError"));
        }
      };
      abortTarget.on("close", onClose);
    }
  }
  return {
    controller,
    signal: controller.signal,
    isAborted: isDisconnected,
    dispose() {
      if (onClose && abortTarget) {
        abortTarget.removeListener?.("close", onClose);
      }
      onClose = null;
    },
  };
}

/**
 * 统一分类专用通道适配器抛出的异常（单模型/分组、首次/401重试四条路径共用）。
 * 优先识别客户端断开（499，不冷却不驱逐粘性），其次首字节超时（504）、
 * 429 额度/限流、402/额度文案、5xx、兜底 502。
 */
async function classifySpecialThrownError({
  err,
  account,
  group = null,
  requestAborted = null,
  fail,
  evictBinding,
}) {
  const errStatus = Number(err?.status ?? err?.statusCode) || 0;
  const errMessage = err?.message || err?.msg || "上游不可达";
  if (isRequestDisconnected(requestAborted)) {
    return { action: "break", error: fail(499, "client_closed_request", "客户端已断开") };
  }
  evictBinding();
  if (err?.name === "TimeoutError" || err?.code === "upstream_timeout") {
    setCooldown(account.id, 30_000);
    return { action: "continue", error: fail(504, "upstream_timeout", "上游响应超时") };
  }
  if (errStatus === 429) {
    if (isRiskControl429(errMessage)) {
      const riskMs = riskCooldownMs(account.provider);
      setCooldown(account.id, riskMs);
      logInfo("gateway", `上游 429 风控/额度窗口：${account.id.slice(0, 12)}（冷却 ${Math.round(riskMs / 60_000)} 分钟，至窗口结束）`);
      return { action: "continue", error: fail(429, "upstream_rate_limited", errMessage) };
    }
    const textSaysQuota = QUOTA_TEXT_RE.test(errMessage);
    if (isQuotaExhaustion429(account, null, err) || textSaysQuota) {
      setCooldown(account.id, quotaExhaustedCooldownMs(account));
      logInfo("gateway", `上游 429 额度用完（抛错路径）：${account.id.slice(0, 12)}（冷却至该号额度重置时刻）`);
      return { action: "continue", error: fail(429, "upstream_quota", errMessage) };
    }
    setCooldown(account.id, 60_000);
    return { action: "continue", error: fail(429, "upstream_rate_limited", errMessage) };
  }
  if (errStatus === 402 || (errStatus >= 400 && errStatus < 500 && QUOTA_TEXT_RE.test(errMessage))) {
    if (group) await recordGroupQuotaExhaustion(account, group);
    setCooldown(account.id, dailyQuotaCooldownMs(account, nextDayFourAm()));
    return { action: "continue", error: fail(402, "upstream_quota", errMessage) };
  }
  if (errStatus >= 500) {
    setCooldown(account.id, 60_000);
    return { action: "continue", error: fail(errStatus, "upstream_unavailable", errMessage) };
  }
  setCooldown(account.id, 30_000);
  return { action: "continue", error: fail(502, "upstream_error", errMessage) };
}

/**
 * 在「账号中继作用域」内执行一次专用通道调用，并回传实际使用的中继。
 *
 * 所有专用通道（chat: null 的 26 个适配器）都应经此调用，否则面板上
 * 绑定的中继对它们无效——那正是本次扩展要修的问题。
 *
 * 返回值：{ response, relay }。relay 为 null 表示本次直连。
 */
async function callSpecialWithRelay(args, globalRelay) {
  const providerId = args.provider?.id || "";
  const clientAbort = bindClientAbort(args.requestAborted);
  // 每账号并发闸门（仅小浣熊）：上游按并发槽限流（实测约 5，超了短 429）。
  // 槽位挂到响应体生命周期上——流式生成期间一直占着，读完/取消/出错才归还。
  const gated = providerId === "xiaohuanxiong";
  let releaseSlot = null;
  try {
    if (gated) {
      releaseSlot = await acquireAccountSlot(args.account?.id, { signal: clientAbort.signal });
    }
    let response;
    let relayUsed = null;
    if (RELAY_UNSUPPORTED_PROVIDERS.has(providerId)) {
      // 不支持中继的渠道：建立「显式直连」作用域，保证内部 directFetch 不被
      // 外层任何残留作用域影响，同时把「为什么没走中继」记进日志。
      response = await runWithRelayFetch(null, () => callSpecialProvider(args), {
        relayId: null,
        provider: providerId,
        signal: clientAbort.signal,
      });
    } else {
      const relay = await resolveChatRelay(args.account, globalRelay);
      const fetchFn = relay ? (url, init) => relayFetch(relay, url, init) : null;
      response = await runWithRelayFetch(
        fetchFn,
        () => callSpecialProvider(args),
        { relayId: relay?.id || null, provider: providerId, signal: clientAbort.signal },
      );
      relayUsed = relay;
    }
    if (releaseSlot) {
      response = holdSlotUntilBodyDone(response, releaseSlot);
      releaseSlot = null;
    }
    return { response, relay: relayUsed };
  } finally {
    if (releaseSlot) releaseSlot();
    clientAbort.dispose();
  }
}

/** 带客户端断开中止信号的流式响应包装：首包抛出与流结束/取消时自动清理监听器。 */
async function runWithAbortableStream(requestAborted, fn) {
  const abort = bindClientAbort(requestAborted);
  try {
    const res = await fn(abort.signal);
    if (!res?.body) {
      abort.dispose();
      return res;
    }
    const innerReader = res.body.getReader();
    let cancelled = false;
    const wrappedBody = new ReadableStream({
      async pull(controller) {
        try {
          const { value, done } = await innerReader.read();
          if (done || cancelled) {
            abort.dispose();
            if (!cancelled) {
              try { controller.close(); } catch {}
            }
            return;
          }
          controller.enqueue(value);
        } catch (err) {
          abort.dispose();
          if (!cancelled) {
            try { controller.error(err); } catch {}
          }
        }
      },
      cancel(reason) {
        cancelled = true;
        abort.dispose();
        return innerReader.cancel(reason).catch(() => {});
      },
    });
    return new Response(wrappedBody, {
      status: res.status,
      statusText: res.statusText,
      headers: res.headers,
    });
  } catch (err) {
    abort.dispose();
    throw err;
  }
}

/**
 * 需要专用上游形态的 provider（非通用 OpenAI/Anthropic 转发）。
 * 返回 Response 或 null（走通用链路）。
 */
async function callSpecialProvider({ provider, token, refreshToken, account, bodyBuffer, modelId, modelFormat, persistAccount, requestAborted = null, rawBodyBuffer = null }) {
  if (provider.id === "kimicode" && modelFormat === "openai_responses") {
    return callKimiCodeResponsesChat({ token, meta: account.meta || {}, bodyBuffer, modelId });
  }
  if (provider.id === "xiaohuanxiong") {
    // deviceId 来自账号 meta（已绑定的号沿用上游下发值），
    // 缺省时通道内部按 JWT sub 派生 —— 见 gateway/xiaohuanxiong.js::desktopDeviceId。
    return callXiaohuanxiongChat({ token, bodyBuffer, modelId, deviceId: account?.meta?.deviceId || "" });
  }
  if (provider.id === "lobsterai") {
    // LobsterAI：/api/proxy/v1/chat/completions，OpenAI 形 SSE。
    // 该端点返回**裸 SSE**（不套 {code,msg,data} 信封），所以这里不做信封解析，
    // 直接把 Response 交回上游处理。详见 gateway/lobsterai.js 文件头。
    // meta 用来带版本号（客户端身份的一部分），缺省时通道内部自己去拉。
    return callLobsteraiChat({ token, bodyBuffer, modelId, account, fetchFn: directFetch });
  }
  if (provider.id === "capy") {
    // Capy（capy.ai）：不是 chat 接口，是 agent 线程协议 —— 一条请求 = 派生子线程 +
    // 轮询事件 + 删线程，通道内部已翻成 OpenAI 响应（流式/非流式都处理）。
    // token 是 Clerk 的 __client cookie；meta 带 orgId（路由必需）。
    // 出网走 directFetch：自动吃登录/上游两个中继作用域（capy.ai 是境外站）。
    // 传入 requestAborted：客户端断开时立即中止轮询并在 finally 中清理远端子线程。
    return runWithAbortableStream(requestAborted, (signal) =>
      callCapyChat({ cookie: token, bodyBuffer, modelId, meta: account.meta || {}, fetchFn: directFetch, signal })
    );
  }
  if (provider.id === "amazonquick") {
    // Amazon Quick（AWS AIDP）：不是 chat 端点，是 WebSocket 会话 + 一条 thread 的回合
    // （AWS EventStream 二进制帧 + rawInputEvent/rawOutputEvent 信封）。通道内部已把
    // 事件流翻成 OpenAI 响应（流式/非流式都处理）。
    // token 是 access token（account.oauth.accessToken）；meta 带每账号的 tenantUrl /
    // surfaceType；account 供 WS 出网读 relayId（HTTP 中继撑不起 WS，通道内会如实报错）。
    // requestAborted：入站请求对象（IncomingMessage）。客户端断开时通道要发
    // stop_generation 让上游停生成 —— 从它翻译出真正的 AbortSignal 再交给通道
    // （直接传 IncomingMessage 不行，fetch 会报 "member signal is not of type AbortSignal"）。
    return runWithAbortableStream(requestAborted, (signal) =>
      callAmazonQuickChat({
        token,
        bodyBuffer,
        modelId,
        meta: account.meta || {},
        account,
        signal,
        // 剥离承载字段**之前**的原始请求体：Anthropic 形入站的
        // thinking.budget_tokens 只存在于 x_anthropic_thinking 里，而
        // stripCacheControlBuffer 会把 budget 丢掉（只留 type）。本渠道需要它把
        // budget 映射成 thinking_effort（见 models/amazonquick.js::quickReasoningEffort）。
        // 只影响本渠道，其它渠道的行为一个字节不变。
        rawBodyBuffer: rawBodyBuffer || null,
      })
    );
  }
  if (provider.id === "trae" || provider.id === "trae-intl") {
    // 区域端点由 providerId 决定（trae → CN，trae-intl → 国际）
    const res = await callTraeChat({ token, meta: account.meta || {}, bodyBuffer, modelId, providerId: provider.id });
    return res.ok ? wrapTraeResponse(res, modelId) : res;
  }
  if (provider.id === "qoder-cn" || provider.id === "qoder-intl") {
    return callQoderChat({ token, refreshToken, account, bodyBuffer, modelId, providerId: provider.id });
  }
  if (provider.id === "qwenwork") {
    return callQwenworkChat({ token, account, bodyBuffer, modelId });
  }
  if (provider.id === "dumate") {
    return callDumateChat({ cookie: token, bodyBuffer, modelId });
  }
  if (provider.id === "doubao-work") {
    // 豆包「工作模式」：上游 SSE 是自有词表（CHUNK_DELTA / STREAM_CHUNK / SSE_REPLY_END），
    // 通道内部已翻成 OpenAI chunk，这里原样返回。
    // meta.deviceId / meta.webId 用于拼上游设备参数（缺省由 Cookie 哈希派生）。
    return callDoubaoWorkChat({ cookie: token, bodyBuffer, modelId, meta: account.meta || {} });
  }
  if (provider.id === "teleagent") {
    return callTeleagentChat({ token, meta: account.meta || {}, bodyBuffer, modelId });
  }
  if (provider.id === "autoclaw-cn" || provider.id === "autoclaw-global") {
    return callAutoclawChat({ providerId: provider.id, token, bodyBuffer, modelId });
  }
  if (provider.id === "stepcode-cn" || provider.id === "stepcode-intl") {
    // StepCode（阶跃星辰桌面端）：OpenAI Chat Completions over SSE；请求头/请求体
    // 归一与排队协议都在 gateway/stepcode.js（对话适配器，批 B）。
    // 排队等待期间不提前返回 Response —— 拿到被受理后的真实响应才返回（见该模块）。
    // rawBodyBuffer：剥离承载字段**之前**的原始体，Anthropic 形入站的
    // thinking.budget_tokens 只在 x_anthropic_thinking 里（见 normalizeStepcodeChatBody）。
    return runWithAbortableStream(requestAborted, (signal) =>
      callStepcodeChat({
        providerId: provider.id,
        token,
        meta: account.meta || {},
        bodyBuffer,
        modelId,
        modelFormat,
        rawBodyBuffer: rawBodyBuffer || null,
        signal,
      })
    );
  }
  if (provider.id === "kimiwork") {
    // 鉴权凭证是 meta.modelApiKey（WORK API key），不是账号 access_token；
    // mint/reuse 出的 key 经 persistAccount 落 meta（modelApiKey/modelApiKeyId），
    // 缺落库的话每次聊天都要走一遍 ListAPIKeys/CreateAPIKey。
    // apiKey 失效时通道内部会先删旧 key 重换一次再重试。
    return callKimiworkChat({ token, meta: account.meta || {}, bodyBuffer, modelId, persist: persistAccount });
  }
  if (provider.id === "cline-free" || provider.id === "cline-pass") {
    return callClineChat({ providerId: provider.id, token, bodyBuffer, modelId });
  }
  if (provider.id === "kuku") {
    // 上游流是自有 SSE 词表（TEXT_BLOCK_DELTA/REPLY_END/DIALOGUE_END/ERROR），
    // 成功响应先翻成 OpenAI chat SSE 再交编排层（与 trae 的 wrap 同一时机）。
    // agent 路径（带 tools/历史 tool_calls）在 kuku.js 内部已聚合为
    // chat.completion JSON（connector 桥无法流式——tool_calls 要收齐才交回），
    // content-type application/json 时原样返回即可。
    // accountId：STOKEN 自愈成功后把新 Cookie 写回该账号（重启后不必重换，
    // 审计 F11 / 批 R2 的 N4）。persist 由 callSpecialProvider 的调用方给出。
    const res = await callKukuChat({ token, bodyBuffer, modelId, accountId: account.id });
    const contentType = String(res.headers.get("content-type") || "");
    if (contentType.includes("application/json")) return res;
    if (!res.ok) return res;
    return new Response(kukuSseToOpenAI(res.body, modelId), { status: res.status, headers: res.headers });
  }
  if (provider.id === "monkeycode" || provider.id === "monkeycode-intl") {
    return callMonkeycodeChat({ providerId: provider.id, token, meta: account.meta || {}, bodyBuffer, modelId });
  }
  if (provider.id === "commandcode") {
    // 上游是 NDJSON（HTTP 恒 200、错误在流内），成功响应翻成 OpenAI chat SSE
    const res = await callCommandcodeChat({ token, bodyBuffer, modelId });
    if (!res.ok) return res;
    return new Response(commandcodeNdjsonToOpenAI(res.body, modelId), { status: res.status, headers: res.headers });
  }
  if (provider.id === "accio" || provider.id === "accio-cn") {
    // 鉴权只是「body 里放 token」，没有签名层；但请求体要先转成 Gemini 信封、
    // 响应要拆 ADK 的帧，必须走专用通道（适配器已翻成 OpenAI SSE）。
    // meta 带 utdid / sgcookie：utdid 是上游 WAF 的硬要求（缺了回拦截页），
    // 缺失时适配器用 userId / token 派生稳定值（参考 credentials.rs::ensure_device）。
    return callAccioChat({ providerId: provider.id, token, bodyBuffer, modelId, meta: account.meta || {} });
  }
  if (provider.id === "codearts") {
    // 凭据是整块 AK/SK/STS + PKCE/DPoP（存进 accessToken 载荷），适配器自己从
    // 账号记录读回；每个请求还要先占会话槽（每账号 3 路并发）再签名。
    return callCodeartsChat({ account, bodyBuffer, modelId });
  }
  if (provider.id === "antigravity") {
    // 推理走 Cloud Code Assist（v1internal 信封 + Gemini 字段路径），适配器已把
    // 响应翻成 OpenAI SSE。凭据以 refresh_token 为准（access 只活一小时）。
    return callAntigravityChat({ token, meta: account.meta || {}, bodyBuffer, modelId });
  }
  if (provider.id === "officeace") {
    // 上游本身 OpenAI 兼容，只是 base 随账号走（meta.baseUrl）、鉴权是 Basic。
    return callOfficeAceChat({ token, meta: account.meta || {}, bodyBuffer, modelId });
  }
  if (provider.id === "orcaterm") {
    // 建会话 → assistant SSE 两步；错误帧不是 JSON（`data: [ERROR]: ...`）。
    return callOrcatermChat({ token, meta: account.meta || {}, bodyBuffer, modelId });
  }
  if (provider.id === "codex") {
    // ChatGPT SIWC 凭据 + Responses 协议（chatgpt.com backend-api/codex）。
    return callCodexChat({ token, meta: account.meta || {}, bodyBuffer, modelId });
  }
  if (provider.id === "grok") {
    // xAI 设备码 OAuth + Responses 协议（api.x.ai/v1）。account 供账号级中继出网。
    return callGrokChat({ token, bodyBuffer, modelId, account });
  }
  if (provider.id === "muse") {
    // DCA token 换出的 minted key + Responses 协议（api.meta.ai/v1，base 随账号）。
    return callMuseChat({ token, meta: account.meta || {}, bodyBuffer, modelId, account });
  }
  if (provider.id === "museweb") {
    // 网页端：Cookie → /api/hatch/token → Noise_XX 通道内 HTTP。
    return callMuseWebChat({ account, meta: account.meta || {}, bodyBuffer, modelId });
  }
  if (provider.id === "devin") {
    // session token + Connect-RPC protobuf（server.codeium.com exa 后端）。
    return callDevinChat({ token, meta: account.meta || {}, bodyBuffer, modelId });
  }
  return null;
}

/**
 * 执行一次 chat completions 上游调用。
 *
 * @param {object} opts
 * @param {Function} [opts.oauthRefreshFetch] 单测注入：`refreshToken` 用的 fetcher。
 *   401 强刷路径默认严格直连 OIDC /token（硬约束 5），测试进程无法联网时需要
 *   注入假上游；生产调用方不传（默认 null → 严格直连）。
 * @returns { upstreamResponse: Response, account, modelInfo, provider }
 */
export async function callChatUpstream(opts) {
  const { bodyBuffer, rawAnthropicBuffer = null, inboundModel, defaultProvider = "auto", accounts, keyringKey, relay, groupOnly } = opts;

  // 长冷却落盘钩子：persistAccountPatch 进来后，「冷却至次日」级别的冷却才跨重启生效。
  // 分组/自定义/单模型三路都从这里进，注册一次全覆盖。
  setCooldownPersister(
    opts.persistAccountPatch
      ? (accountId, untilMs) => opts.persistAccountPatch(accountId, { metaPatch: { cooldownUntil: untilMs } })
      : null
  );

  // 单号渠道账本：供 setCooldown 判断「冷却这个号有没有别的号可跳」。
  // 三路入口都从这里过，刷新一次覆盖全部。
  refreshSoloChannelAccounts(accounts);

  /**
   * `groupOverride` 是**服务端内部**的可选参数：分组连通性测试用它临时指定
   * 一个分组对象（形状与 findGroup 返回值一致），让测试走与真实分组请求
   * 完全相同的候选/上游路径 —— 直连路径要靠 resolveModel 查目录，成员模型
   * 不在目录里时只能得到「模型不存在」，而真实分组路径从来不查目录。
   *
   * ★ 绝不能来自 HTTP 入参：两个入站入口（inbound-server / messages-server）
   *   构造 opts 时逐个字段显式赋值，没有把请求体展开进 opts。不传时
   *   行为逐字不变（仍走 findGroup）。
   */
  const group = await findGroup(inboundModel);
  // 显式传入的临时分组优先于按名字查到的分组（连通性测试专用）；
  // 不传时这一行不执行，下面两行与改动前完全一致。
  if (opts.groupOverride) return callGroupUpstream(opts, opts.groupOverride);
  if (group) return callGroupUpstream(opts, group);

  // groupOnly 下公开 API 只允许手动分组；自定义渠道与内置模型目录都不再暴露。
  if (groupOnly) {
    throw new UpstreamError(404, "model_not_found", "该网关只允许调用手动配置的模型分组");
  }

  const custom = await resolveCustomModel(inboundModel);
  if (custom) return callCustomUpstream(opts, custom);

  const modelInfo = resolveModel(inboundModel, defaultProvider);
  if (!modelInfo) {
    throw new UpstreamError(
      404,
      "model_not_found",
      "模型不存在或同名模型分布在多个渠道；请用渠道前缀（如 cbcn/glm-5.3）或手动分组（直接用分组名）"
    );
  }

  // 选号前先确保额度元数据不是「昨天留下的」：分组路径一直有这个刷新，
  // 直连路径此前没有，于是过期时刻已过的 Bonus/限时包仍参与排序，
  // 而新刷出来的 Bonus 又要等下次手动查额度才进排序。
  try {
    await refreshExpiredQuotas(accounts);
  } catch (err) {
    logWarn("gateway", `到期额度自动刷新失败：${err.message || err}`);
  }

  let lastError = null;
  const attempts = Math.min(MAX_ATTEMPTS, Math.max(1, accounts.length));
  const sessionKey = sessionKeyFrom(bodyBuffer);
  // 粘性键：入站模型 + 该模型可路由到的供应商集合。与会话 ID 无关，
  // 所以客户端不带 x-session-id、或 system 文本变化时粘性依然成立。
  const stickyKey = `${inboundModel}|${[...modelInfo.providerIds].sort().join(",")}`;
  // 400 确定性失败（同 body 同账号必现）：不进全局冷却，仅本请求内跳过已试账号，
  // 避免单个坏请求把整渠道打入冷却、放大成其他会话 503。
  const tried400 = new Set();
  // 「本请求已试过的账号」：单号渠道不再设冷却（见 setCooldown），若不记这个，
  // for 循环每轮都会重新把同一个号算进 available，对同一个 529 反复重试 MAX_ATTEMPTS 次。
  const triedThisRequest = new Set();
  // 「参数修复重试已用过」：max_tokens 超限 / reasoning_effort 非法这类确定性 400，
  // 按上游给的界改写参数后同账号原地重发一次；每请求最多一次，防重试风暴。
  let paramFixTried = false;
  // 「该账号已因 401 强制续期重试过」：保证每个账号每请求最多续期重试一次，
  // 否则续期后仍是 401 会陷入「刷新→重试→401→刷新」的循环。
  const refreshedOn401 = new Set();

  for (let attempt = 0; attempt < attempts; attempt++) {
    // 额度已耗尽的号不进候选池（严格剔除，见 excludeQuotaDead）
    const available = excludeQuotaDead(accounts.filter(
      (a) =>
        a.enabled !== false &&
        a.status !== "credential_invalid" &&
        modelInfo.providerIds.includes(a.provider) &&
        !isCooling(a.id) &&
        !accountPersistCooling(a) &&
        !overAccountBudget(a.id) &&
        !tried400.has(a.id) &&
        !triedThisRequest.has(a.id)
    ));
    if (available.length === 0) {
      if (tried400.size > 0 && lastError) throw lastError; // 全部账号 400：透传真实报文
      if (triedThisRequest.size > 0 && lastError) throw lastError; // 已试过的号全失败：透传真实错误
      // 额度耗尽的账号已被 excludeQuotaDead 剔出池子，所以走到这里意味着
      // 「剩下的全在冷却」或「活号本来就没有」—— 消息把两种原因都说全。
      throw new UpstreamError(503, "no_available_account", "该模型暂无可用账号（额度耗尽或冷却中）");
    }

    let picked = null;
    if (sessionKey) {
      const binding = sessions.get(sessionKey);
      if (binding && binding.untilMs > Date.now()) {
        // 绑定账号必须同时在本轮 available 池里。
        // 注意：跨 provider 时这里会找不到（available 已按 providerIds 过滤），
        // 于是丢弃绑定、交给下面的 sticky 逻辑 —— sticky 会记住 provider，
        // 从而在同一 provider 内保持稳定，不会甩到别的渠道。
        const bound = available.find((a) => a.id === binding.accountId);
        // 绑定账号已被冷却（402/429/403/5xx）→ 丢弃粘性绑定换号，否则每次请求
        // 都先冷却短路、再走轮询，白白多打一轮失败账号。
        if (bound && !isCooling(bound.id)) {
          picked = selectAccount([bound], modelInfo.providerIds, keyringKey);
        } else {
          sessions.delete(sessionKey);
        }
      }
    }
    if (!picked) {
      // 直连路径的选号规则（用户明确要求）：
      //   一直用当前账号；只有当另一个账号**到期时间更早**时才切；
      //   当前账号不可用（冷却/失效）时才换。
      // 不能每次请求重新排序 —— 那样同一个分组会在账号间来回跳，
      // 上游提示词缓存按账号隔离，跳一次就冷启动一次。
      const stick = sticky.get(stickyKey) || null;
      // ── 必须同时匹配 provider ──────────────────────────────────
      // 同一个模型名可能被多个 provider 提供（实测 deepseek-v4.1-flash
      // 同时挂在 ollama 与 trae 上，requestedModel 完全相同，所以
      // stickyKey 也相同）。此前只按 accountId 找，一旦那个账号
      // 不在本轮 available 池里（换 provider 了），就退化成
      // selectAccountByUrgency 的「到期更早」重选 —— 于是同一个会话
      // 在 ollama 与 trae 之间来回跳（日志实测 10 秒内切两次）。
      // 现在记住 provider，只有同 provider 的账号才算「当前账号」。
      const stickAccount = stick
        ? available.find((a) => a.id === stick.accountId && a.provider === stick.provider)
        : null;
      // 粘性账号不在本次可用池里（被冷却/禁用/换模型）→ 视为不可用，重新选。
      const stickUsable = Boolean(stickAccount) && !isCooling(stickAccount.id);
      // 锁定 provider：粘性记录有效时只在同 provider 的账号里挑，
      // 避免「跨 provider 按到期时间比较」把会话甩到另一个渠道。
      const pinnedProvider = stickUsable ? stickAccount.provider : null;
      const pool = pinnedProvider
        ? available.filter((a) => a.provider === pinnedProvider)
        : available;
      picked = selectAccountByUrgency(pool.length ? pool : available, modelInfo.providerIds, keyringKey, {
        current: stickAccount || null,
        currentAt: stick ? stick.at : null,
        currentUsable: stickUsable,
      });
      if (picked && sessionKey) {
        sessions.set(sessionKey, { accountId: picked.account.id, untilMs: Date.now() + SESSION_TTL_MS });
      }
      if (picked) {
        // 按「模型 + 供应商」粘住，不依赖会话 ID（客户端不一定带，哈希也可能变）
        if (sticky.size >= STICKY_MAX_ENTRIES && !sticky.has(stickyKey)) {
          // 简单淘汰：删最早插入的一条，防止模型维度无限增长
          sticky.delete(sticky.keys().next().value);
        }
        sticky.set(stickyKey, {
          accountId: picked.account.id,
          provider: picked.account.provider,
          at: accountUrgencyAt(picked.account),
        });
      }
    }
    // 记一次派发：额度预算按窗口内「派发次数」算（见 overAccountBudget）。
    if (picked) noteDispatch(picked.account.id);
    if (!picked) {
      throw new UpstreamError(503, "no_available_account", "该模型暂无可用账号");
    }
    const { account, accessToken, refreshToken: rt, needsRefresh } = picked;
    // 记「本请求已试」：单号渠道不设冷却时，防止 for 循环对同一个号反复重试
    triedThisRequest.add(account.id);

    /**
     * 记录一次失败，并把「是哪个账号/渠道」写进错误对象（2026-11-05）。
     *
     * ── 为什么需要 ──────────────────────────────────────────
     * 调用记录此前对失败请求只写 provider/accountId = null，因为错误抛到
     * messages-server 时那里不知道是谁失败的。排查「这个 429 是哪个渠道报的」
     * 只能靠猜。这里在抛错的第一现场把上下文记下来，日志直接可查。
     */
    const fail = (status, code, message) => withUpstreamContext(
      new UpstreamError(status, code, message),
      {
        // provider 在本循环稍后才声明（第 866 行附近），fail 只在调用时求值，
        // 那时已赋值；用可选链避免 TDZ 之外的意外。
        family: provider?.family || account.provider,
        provider: account.provider,
        accountId: account.id,
        accountLabel: account.label || null,
        // group 只存在于分组路径，非分组路径用 typeof 判断避免 ReferenceError
        groupName: typeof group !== "undefined" ? (group?.name || null) : null,
        // relayId 这里**不能**写 effectiveRelay：它在第 1148 行才声明，
        // 而本闭包在这之前的失败路径（专用通道 429/402/403 等）就会被调用，
        // 访问未初始化的 const 会抛 ReferenceError，把错误处理本身炸掉
        // （表现为客户端拿到 500、记录里是 ReferenceError 而不是真错误）。
        // 1148 行之后的失败确实有 relay 信息，但当时还没解析出来，记 null 是诚实的。
        relayId: null,
        model: modelInfo?.modelId || null,
      },
    );
    // 该账号本次失败：粘性会话不再指回它，下轮 attempt 换号后重绑新账号。
    // 必须在 catpaw/special 分支之前定义（那边失败路径也要 evict）。
    const evictBinding = () => {
      if (sessionKey && sessions.get(sessionKey)?.accountId === account.id) sessions.delete(sessionKey);
      // 粘性也必须松开，否则失败账号会被下一轮继续选中（冷却判断虽能兜住，
      // 但粘性记录会一直挂着坏号，切回来的时机被拖到冷却结束）。
      if (sticky.get(stickyKey)?.accountId === account.id) sticky.delete(stickyKey);
    };
    const provider = getProvider(account.provider);
    if (!provider) {
      lastError = fail(500, "provider_missing", `未知 provider：${account.provider}`);
      // 失效绑定不再保留：该账号连 provider 都缺失，粘住只会重复失败
      evictBinding();
      continue;
    }

    let token = accessToken;
    // 门控用 canAutoRefresh（按「有没有续期实现」判），不再用 provider.oauth。
    // provider.oauth 只对 codebuddy-cn/intl 有值，此前把 minimax/trae/qoder/cline/
    // autoclaw/accio/codearts/antigravity/orcaterm/xiaohuanxiong 等渠道的续期整段短路掉了
    // —— token 一过期就 401、直接判账号失效。详见 accounts/refresh.js。
    const refreshable = canAutoRefresh(account.provider, refreshMeta(account, accessToken), provider);
    // 密码重登型渠道（loomy）没有 refresh_token，用「能不能重登」作为是否具备凭据的判据
    const hasCredential = Boolean(rt)
      || (usesReloginRenewal(account.provider) && refreshable)
      || (TOKEN_ONLY_REFRESH_PROVIDERS.has(account.provider) && Boolean(accessToken));
    if (needsRefresh && hasCredential && refreshable) {
      let refreshed = null;
      try {
        refreshed = await refreshToken(account.provider, rt, undefined, refreshMeta(account, accessToken)); // 固定直连
      } catch (err) {
        // refresh_token 被吊销（invalid_grant）→ 凭证永久失效：标记账号、冷却，换号
        if (err?.code === "credential_invalid") {
          if (sessionKey && sessions.get(sessionKey)?.accountId === account.id) sessions.delete(sessionKey);
          await markAccountInvalid(account, opts.persistAccountPatch, err.message);
          setCooldown(account.id, 300_000);
          lastError = fail(401, "upstream_auth", err.message);
          continue;
        }
        logWarn("oauth", `临期续期失败，继续使用现有凭据：${account.provider}（${err?.message || err}）`);
      }
      if (refreshed) {
        // ★ 2026-12-04（批 A 审查 P2-2）：会话型渠道（StepCode）的续期结果只带 metaPatch，不带模型 key。
        //      原写法无条件替换会把 token 变成 undefined（`Bearer undefined`）；其它渠道的结果都带 accessToken，行为不变。
        if (refreshed.accessToken) token = refreshed.accessToken;
        if (opts.persistAccountPatch) await opts.persistAccountPatch(account.id, refreshed);
      }
    }

    const isAnthropic = provider.id === "kimicode"
      ? modelInfo.format === "anthropic"
      : modelInfo.format === "anthropic" || provider.chat?.format === "anthropic";
    // 内部形态里的 cache_control 承载字段（见 protocol/anthropic.js）只对 Anthropic 形
    // 上游有意义：那里由 openAIToAnthropicRequest 还原成真正的断点。发给 OpenAI 形上游 // 及其专用适配器前必须清掉——它们不认这个非标准字段，严格上游会直接 400。
    const outboundBuffer = isAnthropic ? bodyBuffer : stripCacheControlBuffer(bodyBuffer);
    // catpaw 的 chat 为 null（专用通道），chatUrl 在其分支内不使用，先判空防 500
    const chatUrl = provider.id === "kimicode"
      ? kimiCodeMessagesUrl(account.meta || {}, { betaApi: modelInfo.betaApi === true })
      : provider.chat
        ? (isAnthropic && provider.chat.anthropicBaseUrl ? provider.chat.anthropicBaseUrl : provider.chat.baseUrl)
        : null;
    const upstreamSessionId = String(account.provider).startsWith("zcode")
      ? resolveZcodeSessionId(opts.clientSessionId, sessionKey, account.id)
      : "";
    if (provider.id === "catpaw") {
      // 请求体超限是请求级确定性失败：不冷却账号、不占上游往返，直接换下一个账号
      if (outboundBuffer.length > CATPAW_MAX_BODY_BYTES) {
        evictBinding();
        lastError = fail(413, "upstream_request_too_large", "请求体超过 CatPaw 上游大小限制，已跳过该渠道");
        continue;
      }
      // requestAborted 是入站 HTTP 请求对象（IncomingMessage），不是 AbortSignal；
      // 直接当 signal 传会触发 fetch 的 "member signal is not of type AbortSignal"。
      // 这里用真正的 AbortController，把「客户端断开」翻译成 signal 再交给适配器。
      const catpawAbort = bindClientAbort(opts.requestAborted);
      try {
        // catpaw 同样是专用通道（chat: null），出站也要吃账号中继作用域，
        // 否则面板上给它绑的中继不生效。
        const catpawRelay = await resolveChatRelay(account, relay);
        const catpawFetch = catpawRelay
          ? (url, init) => relayFetch(catpawRelay, url, init)
          : null;
        const upstreamResponse = await runWithRelayFetch(
          catpawFetch,
          () => callCatpawChat({
            token,
            uid: account.meta?.uid,
            bodyBuffer: outboundBuffer,
            modelId: modelInfo.modelId,
            signal: catpawAbort.signal,
          }),
          { relayId: catpawRelay?.id || null, provider: "catpaw" },
        );
        clearSoloFailureStreak(account.id);
        return { upstreamResponse, account, modelInfo, provider, relay: catpawRelay };
      } catch (err) {
        if (catpawAbort.isAborted()) {
          lastError = fail(499, "client_closed_request", "客户端已断开");
          break;
        }
        // 与分组路径同语义：冷却本账号、记错误、换下一个账号，而不是直接中止整个循环。
        // 直接 throw 会跳过其它 provider 的账号（同名模型可能同时挂在 codebuddy 等渠道上）。
        evictBinding();
        if (Number(err?.status || err?.statusCode) === 413) {
          // 阈值内仍被上游 413 拒绝：请求级确定性失败，不冷却账号（小请求体仍可用）
          lastError = fail(413, "upstream_request_too_large", "请求体超过 CatPaw 上游大小限制");
          continue;
        }
        setCooldown(account.id, 30_000);
        lastError = fail(502, "catpaw_error", err.message || "CatPaw 上游失败");
        continue;
      } finally {
        catpawAbort.dispose();
      }
      // callCatpawChat 失败一律抛错（上方 catch 已按账号粒度切号），成功则同步
      // return —— 这里不再有「返回错误 Response」的路径需要单独判 ok。
    }
    let special;
    let specialRelay = null;
    try {
      const outcome = await callSpecialWithRelay({
        provider,
        token,
        refreshToken: rt,
        account,
        bodyBuffer: outboundBuffer,
        modelId: modelInfo.modelId,
        modelFormat: modelInfo.format,
        persistAccount: opts.persistAccountPatch
          ? (patch) => opts.persistAccountPatch(account.id, patch)
          : null,
        requestAborted: opts.requestAborted || null,
        // 剥离前的原始体：只有 amazonquick 适配器会读（见 callSpecialProvider
        // 的 amazonquick 分支），其它渠道收到也不使用。
        rawBodyBuffer: bodyBuffer,
      }, relay);
      special = outcome.response;
      specialRelay = outcome.relay;
    } catch (err) {
      const outcome = await classifySpecialThrownError({
        err,
        account,
        requestAborted: opts.requestAborted || null,
        fail,
        evictBinding,
      });
      lastError = outcome.error;
      if (outcome.action === "break") break;
      continue;
    }
    // 专用通道（catpaw / minimax / trae / qoder / cline / autoclaw / accio /
    // codearts / antigravity / orcaterm / xiaohuanxiong 等，全部 chat: null）
    // 也享受「401 → 强制续期 → 重试一次」。
    //
    // 这些渠道**正是**本次修好门控的那批：它们的 token 寿命短（minimax 1h、
    // cline 1h、orcaterm 2h），预判窗口（临期 5 分钟）常常来不及覆盖
    // 「上游提前作废」或「恰好在这一刻过期」的情况。此前 401 直接
    // markAccountInvalid —— 把账号钉成 credential_invalid，而手里明明有能刷新的凭据。
    // 不补这一段，前面的门控修复对这 14 个渠道等于白做。
    if (special && special.status === 401 && refreshable && !refreshedOn401.has(account.id)) {
      refreshedOn401.add(account.id);
      const forced = await forceRefreshOn401(account, rt, token, opts.persistAccountPatch, opts.oauthRefreshFetch || null);
      if (forced?.invalid) {
        evictBinding();
        await markAccountInvalid(account, opts.persistAccountPatch, forced.message);
        setCooldown(account.id, 300_000);
        lastError = fail(401, "upstream_auth", forced.message);
        continue;
      }
      if (forced?.accessToken) {
        token = forced.accessToken;
        logInfo("gateway", `上游 401，已强制续期并重试：${account.id.slice(0, 12)}`);
        // 旧 401 响应的 body 不会有人读：先取消，归还该账号的并发槽。
        try { await special.body?.cancel(); } catch {}
        try {
          const retried = await callSpecialWithRelay({
            provider,
            token,
            refreshToken: rt,
            account,
            bodyBuffer: outboundBuffer,
            modelId: modelInfo.modelId,
            modelFormat: modelInfo.format,
            persistAccount: opts.persistAccountPatch
              ? (patch) => opts.persistAccountPatch(account.id, patch)
              : null,
            requestAborted: opts.requestAborted || null,
            // 与首次调用同义：401 强刷后的同号重试也必须带剥离前的原始体，
            // 否则 amazonquick 在 Anthropic 形入站下拿不到 thinking.budget_tokens，
            // 思考强度会从 medium 退化成 high（第 2 批审查 P1）。
            rawBodyBuffer: bodyBuffer,
          }, relay);
          special = retried.response;
          specialRelay = retried.relay;
        } catch (err) {
          const outcome = await classifySpecialThrownError({
            err,
            account,
            requestAborted: opts.requestAborted || null,
            fail,
            evictBinding,
          });
          lastError = outcome.error;
          if (outcome.action === "break") break;
          continue;
        }
      }
    }
    if (special) {
      if (special.status >= 200 && special.status < 300) {
        // kimiwork 上游是 Anthropic Messages：SSE/JSON 先归一成 OpenAI 形再交编排层，
        // 与通用 anthropic 上游（normalizeAnthropicUpstream）同一时机、同一转换。
        const upstreamResponse = provider.id === "kimiwork"
          ? normalizeAnthropicUpstream(special, modelInfo.modelId)
          : special;
        clearSoloFailureStreak(account.id);
        return { upstreamResponse, account, modelInfo, provider, relay: specialRelay };
      }
      // 上游任何报错都换号/换渠道：先读错误文案，已知账号级失败按冷却语义处理，
      // 其余（含 400/404 等请求级失败，以及用 400 承载「积分不足」的渠道）按文案分流。
      const message = await upstreamErrorMessage(special, `上游错误（HTTP ${special.status}）`);
      evictBinding();
      // 中继自己拒绝目标（白名单是旧实例）——这不是账号问题，不该冷却账号，
      // 也不该换号重试：换号后仍然走同一个中继、仍然会被拒，只会白跑
      // MAX_ATTEMPTS 次中继往返，最后把错误覆盖成某个中间账号的其它错误。
      // 因此这里直接抛出，让调用方立刻看到「重新部署中继」的提示。
      if (specialRelay && isRelayRejection(special)) {
        logWarn("relay", `中继拒绝目标：${specialRelay.id || specialRelay.url}`);
        throw new UpstreamError(
          502,
          "relay_target_rejected",
          relayRejectionHint(specialRelay.name || specialRelay.id || "该中继"),
        );
      }
      // 软提示：旧版中继没有 x-relay-error 头，只能靠文案猜。仅记日志，不影响分流。
      if (specialRelay && isLikelyOldRelayRejection(specialRelay, special.status, message)) {
        logWarn("relay", `响应疑似来自旧版中继（无 x-relay-error 头）：${specialRelay.id || specialRelay.url}，如报 invalid target 请重新部署该中继`);
      }
      /**
       * ★ 2026-11-23：渠道声明「要求人工验证，换号也没用」时直接抛出，不再换号。
       *
       * ── 为什么必须单独立一条分支
       *   下面 429 分支只做 `setCooldown(account.id, …)` 再 `continue` ——
       *   也就是**冷却这一个号，接着换下一个号重试**（MAX_ATTEMPTS=4）。
       *   而豆包的风控验证码是**出口级**限制：换号 → 同一出口 IP 再撞一次 →
       *   风控加深。参考实现对此的原话是「要求人工验证时，换账号或重试都不会变好，
       *   反而每次重试都在加深风控」，它用 `X-Magpie-Refused` 头让宿主直接失败。
       *
       *   本仓没有那套宿主语义，改由**渠道自己**用 `x-refused` 表态，
       *   这里识别到就抛 UpstreamError —— 与上面「中继拒绝目标」同一种处置：
       *   重试没有意义的事，就只失败一次。
       *
       * ── 为什么渠道侧不用 403
       *   403 在本仓是「换号」语义（见下方分支），用 403 表达「别换号」会正好
       *   触发要避免的行为。渠道侧发 429 + retry-after 负责单号冷却，
       *   请求级终止由这条负责。
       */
      const refused = special.headers.get?.("x-refused");
      if (refused) {
        logWarn("gateway", `渠道声明拒绝重试（${refused}），停止换号：${message.slice(0, 140)}`);
        throw new UpstreamError(
          special.status === 429 ? 429 : 403,
          "upstream_refused",
          message || "上游要求人工验证，重试与换号均无效",
        );
      }
      if (special.status === 401) {
        lastError = await handleUnrecoverable401(account, hasCredential, opts, {
          evict: evictBinding,
          message,
        });
      } else if (special.status === 429) {
        // 429 分两种：CodeBuddy 是额度用完 → 冷却到该号自己的重置时刻；
        // 其余渠道按 retry-after。详见 isQuotaExhaustion429() 的注释。
        if (isRiskControl429(message)) {
          const riskMs = riskCooldownMs(account.provider);
          setCooldown(account.id, riskMs);
          lastError = fail(429, "upstream_rate_limited", message);
          logInfo("gateway", `上游 429 风控/额度窗口：${account.id.slice(0, 12)}（冷却 ${Math.round(riskMs / 60_000)} 分钟，至窗口结束）`);
        } else if (isQuotaExhaustion429(account, special)) {
          setCooldown(account.id, quotaExhaustedCooldownMs(account));
          lastError = fail(429, "upstream_quota", message);
          logInfo("gateway", `上游 429 额度用完：${account.id.slice(0, 12)}（冷却至该号额度重置时刻）`);
        } else {
          setCooldown(account.id, retryAfterMs(special));
          lastError = fail(429, "upstream_rate_limited", message);
        }
      } else if (special.status === 402 || QUOTA_TEXT_RE.test(message)) {
        setCooldown(account.id, dailyQuotaCooldownMs(account, nextDayFourAm()));
        lastError = fail(402, "upstream_quota", message);
      } else if (special.status === 403) {
        setCooldown(account.id, 5 * 60_000);
        lastError = fail(403, "upstream_forbidden", message);
      } else if (special.status >= 500) {
        setCooldown(account.id, 60_000);
        lastError = fail(special.status, "upstream_unavailable", message);
      } else {
        // 请求级失败（400/404/409…）：同渠道重放无意义，不冷却，换号/换渠道重试
        tried400.add(account.id);
        lastError = fail(special.status, "upstream_rejected", message);
        logInfo("gateway", `上游 ${special.status}：${account.id.slice(0, 12)}（换号/换渠道重试）`, { message });
      }
      continue;
    }
    /**
     * ★ 2026-12-04：通用路径的 chatUrl 判空（批 A 审查 P1-3）。
     *
     * 仓库里 `chat: null` 的渠道必须有一个专用适配器分支（provider.id === …）；
     * 漏了分支的渠道一旦被选中，就会带着 `chatUrl=null` 落到下面
     * `fetchCodeBuddyWithChannelFallback(doFetch, null, …)` →
     * `safe-fetch.checkOutboundUrl(null)` 抛 SafeFetchError → 被外层 catch 吞成
     * 502「上游不可达」**并冷却该账号**（用户看不出真实原因）。
     * StepCode 在批 A 就处于这个状态（模型已进 /api/models，适配器在批 B）。
     *
     * 放在 special 分支之后、通用转发之前：专用分支允许 chatUrl 为空，只有真正
     * 要发通用 HTTP 请求时才必须有一个 URL。属于**渠道无关**的安全网，
     * 批 B 接上适配器后自然不再命中，保留以防将来再漏分支。
     * 不 setCooldown：这是配置缺口，不是账号问题。
     */
    if (!chatUrl) {
      lastError = fail(501, "chat_adapter_missing", `渠道 ${provider.id} 尚未接入对话适配`);
      logWarn("gateway", `渠道 ${provider.id} 未声明 chat 端点且无专用适配器，已跳过（不冷却）`);
      continue;
    }
    let upstreamBody;
    if (isAnthropic) {
      const anthropicBody = buildAnthropicUpstreamBody({
        rawAnthropicBuffer,
        bodyBuffer,
        modelId: modelInfo.modelId,
        provider,
        account,
      });
      upstreamBody = Buffer.from(JSON.stringify(anthropicBody), "utf8");
    } else {
      // 出站前清孤儿 tool_call↔tool 配对，防上游「工具记录不完整」400 顶死会话
      upstreamBody = replaceModelInBody(sanitizeToolPairing(outboundBuffer), modelInfo.modelId);
    }
    // 腾讯 WorkBuddy / CodeBuddy 的 WAF 会对 "DeepSeek Harness" 直接返回 11128，
    // 属于请求入口的纯文本拦截而非模型拒绝。仅在 codebuddy 渠道插入零宽空格规避，
    // 其它渠道不动（无必要，且避免无谓改报文）。见 gateway/dsh-sanitize.js。
    if (String(account.provider).startsWith("codebuddy-")) {
      upstreamBody = sanitizeDshBuffer(upstreamBody);
    }
    if (provider.chat?.forceStream && provider.chat.format === "openai") {
      try {
        const forced = JSON.parse(upstreamBody.toString("utf8"));
        forced.stream = true;
        upstreamBody = Buffer.from(JSON.stringify(forced), "utf8");
      } catch {
        // 保持原样，交给上游判断
      }
    }

    // 与专用通道路径共用 resolveChatRelay：两条路径必须对「mock 中继」同口径，
    // 否则同一份演示数据会在通用渠道生效、在专用渠道被跳过。
    const effectiveRelay = await resolveChatRelay(account, relay);
    const doFetch = effectiveRelay
      ? (url, init) => relayFetch(effectiveRelay, url, init)
      : (url, init) => directFetch(url, init);

    /**
     * 发一次上游请求。
     *
     * 抽成函数是为了支持「401 → 强制续期 → 原样重试一次」：重试必须复用完全相同的
     * 请求体与头，只换 token，否则重试出来的结果不可比。
     */
    // ── 出口必须对齐（2026-11-04 借鉴 zcode2api）──────────────────
    // 验证码 token 与**求解时的出口 IP** 绑定。若请求走中继、求解走本机，
    // 上游看到「token 是 A IP 解的、请求从 B IP 来」会判 unusual activity（3012）。
    // 所以把本次请求的出网通道翻译成 Chromium 代理传给求解器；
    // HTTP 中继（x-relay 协议）Chromium 用不了 → 返回 null → 宁可不带验证码，
    // 也不要带一枚出口必错的 token（那反而主动触发风控）。
    // 声明在 performFetch 外层：3012 清桶在响应处理里读 captchaEgress，
    // 声明进函数内部会让响应处理拿到 ReferenceError（2026-11-05 事故根因）。
    // 声明在 performFetch 外层：3012 清桶在响应处理里读 captchaEgress，
    // 声明进函数内部会让响应处理拿到 ReferenceError（2026-11-05 事故根因）。
    //
    // 注意：captchaHeaders 也提到了外层（同样是为了让响应处理能读到），
    // 所以**必须在每次 performFetch 开头重置**，否则 401 续期重试时会复用
    // 上一次的旧验证码头（旧行为是每次调用重新取）。
    let captchaHeaders = {};
    let captchaEgress = "";
    const performFetch = async (tokenValue, bodyOverride = null) => {
      captchaHeaders = {};
      const clientAbort = bindClientAbort(opts.requestAborted);
      const timeoutAbort = new AbortController();
      let timedOut = false;
      const timeout = setTimeout(() => {
        timedOut = true;
        timeoutAbort.abort(new DOMException("Upstream headers timeout", "TimeoutError"));
      }, FIRST_BYTE_TIMEOUT_MS);
      try {
        // Z.AI Coding Plan（JWT）通道要求阿里云无痕验证参数，否则上游按风控拒绝。
        // 用凭据形态判断：JWT 是 3 段点分；API Key 形态（apiKey.secret 或裸 key）不需要验证码。
        // 取参数走预解池，稳态下是内存命中。
        const tokenStr = String(tokenValue || "");
        const isJwt = tokenStr.split(".").length === 3 && !tokenStr.includes(" ");
        if (account.provider === "zcode-zai" && isJwt) {
          const egressProxy = captchaEgressProxy(effectiveRelay);
          if (egressProxy === null) {
            logWarn("captcha", "本次请求走 HTTP 中继，Chromium 无法使用该通道，跳过验证码");
          } else {
            captchaEgress = egressProxy;
            const verify = await getVerifyParam(egressProxy);
            if (verify) captchaHeaders = { [CAPTCHA_HEADER]: verify };
          }
        }
        // ZCode 系渠道（bigmodel/zai）：服务端会把开放平台端点改写到
        // zcode.z.ai/api/v1/ultra（并改用 X-Zcode-Authorization）。打旧端点照样
        // 200，但前缀缓存命中率塌到 0~20%（2026-10-25 实测）。映射表由上游下发，
        // 失败 fail-open 保持原 URL。见 gateway/zcode-endpoint.js。
        let fetchUrl = chatUrl;
        let zcodeAuthHeader = null;
        if (String(account.provider).startsWith("zcode")) {
          const routed = await routeZcodeUrl(chatUrl, tokenValue, account.meta || {});
          fetchUrl = routed.url;
          zcodeAuthHeader = routed.authHeader;
        }
        const response = await fetchCodeBuddyWithChannelFallback(doFetch, fetchUrl, {
          method: "POST",
          headers: {
            ...headersFor(provider, tokenValue, account.meta, upstreamSessionId),
            ...(account.provider.startsWith("codebuddy-") ? codebuddyConversationHeaders(sessionKey, account.meta, tokenValue, provider.host) : {}),
            ...(isAnthropic && (provider.id === "opencode-zen" || provider.id === "opencode-go" || provider.id === "mimo-plan")
              ? { "x-api-key": tokenValue, "anthropic-version": "2023-06-01" }
              : {}),
            ...captchaHeaders,
            // 端点映射指定的鉴权头（如 X-Zcode-Authorization），与原有头并存
            ...(zcodeAuthHeader ? { [zcodeAuthHeader]: tokenValue } : {}),
            "Content-Type": "application/json",
            Accept: "text/event-stream",
          },
          body: bodyOverride || upstreamBody,
          signal: AbortSignal.any([clientAbort.signal, timeoutAbort.signal]),
        }, account.provider);
        return response;
      } catch {
        if (clientAbort.isAborted()) {
          throw fail(499, "client_closed_request", "客户端已断开");
        }
        if (timedOut) {
          throw fail(504, "upstream_timeout", "上游首字节超时");
        }
        throw fail(502, "upstream_error", "上游不可达");
      } finally {
        clearTimeout(timeout);
        clientAbort.dispose();
      }
    };

    let res = await performFetch(token);

    // ── 3012 风控 / 验证码失效 → 清该出口的桶（2026-11-04）──────────
    // 上游判「unusual activity」时，池里剩下的 token 也已不可信。
    // 不清的话会继续把旧 token 打出去，持续 3012 直到 TTL（90s×2 枚）自然过期。
    // 参考项目在 gateway 里做 captcha_manager.invalidate()，这里对应实现。
    if (captchaEgress && (res.status === 403 || res.status === 400)) {
      try {
        const peek = await res.clone().text();
        if (/3012|unusual\s+activity/i.test(peek)) {
          invalidateCaptchaPool(captchaEgress);
          logWarn("captcha", `上游判 unusual activity（3012），已清 ${captchaEgress} 出口的验证码池`);
        }
      } catch {
        // 读不到 body 就算了，不影响主流程
      }
    }

    /**
     * 401 → 强制续期 → 重试一次（同账号）。
     *
     * ── 为什么必须这么做 ──────────────────────────────────────
     * 选账号时的 `needsRefresh` 只在**临期 5 分钟**内为真。token 恰好在这一瞬过期、
     * 或上游提前作废旧 token 时，到这里就是一个 401。原逻辑对 401 直接
     * `markAccountInvalid` —— 把账号钉成 `credential_invalid` 并停用，而实际上
     * 手里就握着一个能刷新它的 refresh_token。
     *
     * 实测后果：用户看到「很多账号莫名失效，只能删掉重登」，而账号本身完全健康。
     * 上游实测 的统一做法是：401 时强制刷一次并原地重试一次，
     * 用 `refreshed` 标志保证每账号每请求最多重试一次，避免打转。
     *
     * 与上方 `needsRefresh` 分支的区别：那个是「预判将过期」，这个是「已被拒绝」，
     * 后者的证据更强，所以这里用 force 语义（忽略时间窗口）刷。
     */
    if (res.status === 401 && refreshable && !refreshedOn401.has(account.id)) {
      refreshedOn401.add(account.id);
      const forced = await forceRefreshOn401(account, rt, token, opts.persistAccountPatch, opts.oauthRefreshFetch || null);
      if (forced?.invalid) {
        evictBinding();
        await markAccountInvalid(account, opts.persistAccountPatch, forced.message);
        setCooldown(account.id, 300_000);
        lastError = fail(401, "upstream_auth", forced.message);
        continue;
      }
      if (forced?.accessToken) {
        token = forced.accessToken;
        logInfo("gateway", `上游 401，已强制续期并重试：${account.id.slice(0, 12)}`);
        res = await performFetch(token);
      }
    }

    // 确定性参数 400（max_tokens 超上限 / reasoning_effort 非法）：按上游给的界改写
    // 出站体后同账号原地重发一次。换号救不了这类错误——所有账号拿到的请求体相同。
    if (res.status === 400 && !paramFixTried) {
      let fix = null;
      try {
        fix = paramFixFrom400(await upstreamErrorMessage(res.clone(), ""));
      } catch {
        fix = null;
      }
      const fixed = fix && applyParamFixToBody(upstreamBody, fix);
      if (fixed) {
        paramFixTried = true;
        logInfo("gateway", `上游 400 参数修复重试：${account.id.slice(0, 12)}`);
        res = await performFetch(token, fixed);
      }
    }

    if (res.status === 401) {
      logError("gateway", `上游 401：${account.id.slice(0, 12)}（换号重试）`);
      lastError = await handleUnrecoverable401(account, hasCredential, opts, {
        evict: evictBinding,
        message: "上游鉴权失败",
      });
      continue;
    }

    if (res.status === 429) {
      evictBinding();
      // ── 429 要分两种，不能一律按「临时限流」冷却 60 秒 ────────────
      // CodeBuddy 的 429 是**额度用完**（日/周/月包 + 各 Bonus Pack 都烧光），
      // 冷却几十秒再试必然还是失败。用户实测其它渠道不是这样 —— 它们的 429
      // 多为真·限流，几十秒后就恢复，按 retry-after 处理才对。
      //
      // 判据三层（按可信度递减）：
      //   1. 适配器显式标注（配额耗尽标记头）—— 它最懂上游那句话（accio 已接）
      //   2. 渠道白名单（isQuotaExhaustion429）—— 目前只有 CodeBuddy
      //   3. 响应文案命中额度关键词 —— 兜底「没打标记、HTTP 层真返回 429、
      //      且 body 含额度措辞」的渠道。这里只看**额度**关键词
      //      （QUOTA_TEXT_RE），不看 rate limit 类，不会把限流误判成锁到明天。
      //
      // 已知盲区：错误只出现在**流内**（HTTP 200 + SSE 帧）的渠道，四层判据
      // 统统看不到。典型是 commandcode —— 它的 /alpha/generate HTTP 层只承载
      // 参数级失败，认证/限流/余额都在 NDJSON 流内（见 gateway/commandcode.js
      // 的 failMessage）。要覆盖它得在适配器把流内 error 帧上抛或打标，
      // 属独立改动，目前未做。
      //
      // 冷却时长也不写死「次日 04:00」：CodeBuddy 每个号、每个包的重置时刻
      // 都不同（实测 Monthly 到 11-30、Bonus Pack 1 到次日 08:54、
      // Bonus Pack 2 到后天 09:58…），用 quotaExhaustedCooldownMs 取该号
      // 最近的将来重置点。
      const limitedText = await res.text().catch(() => "");
      // 风控临时限制（小浣熊 200109「几小时后自动解除」）先判：按普通
      // 限流只冷却 60s 会让引擎每分钟重打同一个被封的号。
      if (isRiskControl429(limitedText)) {
        const riskMs = riskCooldownMs(account.provider);
        setCooldown(account.id, riskMs);
        lastError = fail(429, "upstream_rate_limited", "上游风控临时限制账号");
        logInfo("gateway", `上游 429 风控/额度窗口：${account.id.slice(0, 12)}（冷却 ${Math.round(riskMs / 60_000)} 分钟，至窗口结束）`);
        continue;
      }
      const textSaysQuota = QUOTA_TEXT_RE.test(limitedText);
      if (isQuotaExhaustion429(account, res) || textSaysQuota) {
        setCooldown(account.id, quotaExhaustedCooldownMs(account));
        lastError = fail(429, "upstream_quota", "上游日额度已用完（冷却至次日）");
        logInfo(
          "gateway",
          `上游 429 额度用完：${account.id.slice(0, 12)}（${textSaysQuota ? "按响应文案判定，" : ""}冷却至该号额度重置时刻）`
        );
      } else {
        setCooldown(account.id, retryAfterMs(res));
        lastError = fail(429, "upstream_rate_limited", "上游限流");
        logInfo("gateway", `上游 429：${account.id.slice(0, 12)}（冷却后换号）`);
      }
      continue;
    }
    if (res.status === 402) {
      evictBinding();
      setCooldown(account.id, dailyQuotaCooldownMs(account, nextDayFourAm()));
      lastError = fail(402, "upstream_quota", "上游额度不足");
      continue;
    }
    if (res.status === 403) {
      evictBinding();
      setCooldown(account.id, 5 * 60_000);
      lastError = fail(403, "upstream_forbidden", "上游拒绝访问");
      continue;
    }
    if (res.status === 400) {
      // 11148 工具配对校验：不冷却、不重复撞号；真实限流/额度错误按响应分流。
      evictBinding();
      tried400.add(account.id);
      const message = await upstreamErrorMessage(res, `上游错误（HTTP 400，${account.provider}）`);
      const pairing = /11148|tool calls and tool results do not match/i.test(message);
      if (QUOTA_TEXT_RE.test(message)) {
        const retryMs = retryAfterMs(res, 0);
        setCooldown(account.id, retryMs > 0 ? retryMs : dailyQuotaCooldownMs(account, nextDayFourAm()));
        lastError = fail(402, "upstream_quota", message);
      } else {
        const retryMs = pairing ? 0 : retryAfterMs(res, 0);
        if (retryMs > 0) setCooldown(account.id, retryMs);
        lastError = fail(400, "upstream_rejected", message);
        logInfo("gateway", `上游 400：${account.id.slice(0, 12)}（换号/换渠道重试）`, { message });
      }
      continue;
    }
    if (res.status >= 500) {
      evictBinding();
      setCooldown(account.id, 60_000);
      lastError = fail(res.status, "upstream_unavailable", "上游临时不可用");
      continue;
    }
    if (res.status >= 300) {
      // 兜底：任何未列举的上游报错（3xx/404/409/422…）同样换号/换渠道，不透传给客户端
      evictBinding();
      tried400.add(account.id);
      const message = await upstreamErrorMessage(res, `上游错误（HTTP ${res.status}）`);
      if (QUOTA_TEXT_RE.test(message)) {
        const retryMs = retryAfterMs(res, 0);
        setCooldown(account.id, retryMs > 0 ? retryMs : dailyQuotaCooldownMs(account, nextDayFourAm()));
        lastError = fail(402, "upstream_quota", message);
      } else {
        lastError = fail(res.status, "upstream_rejected", message);
        logInfo("gateway", `上游 ${res.status}：${account.id.slice(0, 12)}（换号/换渠道重试）`, { message });
      }
      continue;
    }

    cooldowns.delete(account.id);
    clearSoloFailureStreak(account.id);
    await clearPersistedCooldown(account, opts);
    logInfo("gateway", "上游调用完成", {
      provider: account.provider,
      status: res.status,
      relay: effectiveRelay?.id || null,
    });

    const normalizedRaw = isAnthropic ? normalizeAnthropicUpstream(res, modelInfo.modelId) : res;
    // OpenDesign 的 tool_calls 偶发不规范（index 从 1 起 / 增量帧 name:null），
    // 会让客户端把两次调用的 arguments 拼在一起（Unexpected non-whitespace character
    // after JSON）。这里无条件重写，不依赖「本次是否触发」。
    const normalized = provider.id === "opendesign"
      ? await wrapOpenDesignResponse(normalizedRaw)
      : normalizedRaw;
    return { upstreamResponse: normalized, account, modelInfo, provider, relay: effectiveRelay || null };
  }

  if (listEnabledAccounts(accounts, modelInfo.providerIds).length === 0) {
    throw new UpstreamError(503, "no_available_account", "该模型暂无可用账号");
  }
  throw lastError || new UpstreamError(503, "no_available_account", "无可用账号");
}

const groupCursors = new Map();

function memberWeight(member) {
  const weight = Math.round(Number(member?.weight));
  if (!Number.isFinite(weight)) return 1;
  return Math.min(100, Math.max(1, weight));
}

/** 权重随机排序；全部权重为 1 时保持原顺序，避免改变旧分组行为。 */
function weightedOrder(candidates) {
  if (!candidates.some((candidate) => memberWeight(candidate.member) > 1)) return candidates;
  return candidates
    .map((candidate) => ({
      candidate,
      // 负载均衡用随机数，不使用 Math.random，避免被安全扫描标记为可预测。
      rank: (randomInt(0, 2 ** 32) / 2 ** 32) ** (1 / memberWeight(candidate.member)),
    }))
    .sort((a, b) => b.rank - a.rank)
    .map((item) => item.candidate);
}

/**
 * 手动模型分组：成员可以来自不同 provider/channel，使用各自不同的上游模型 id。
 * - sticky：会话绑定成员+账号；首次按权重随机（全 1 时按配置顺序），失败才切下一个。
 * - round_robin：按成员顺序轮换，权重决定一个轮次内的出现次数。
 * - weighted：每次请求按权重随机，不做会话绑定。
 */
async function recordGroupQuotaExhaustion(account, group) {
  if (group.expiryPriority === false || !account?.meta?.quotaExpiry) return;
  const expiry = markAccountQuotaExhausted(account);
  if (!expiry) return;
  try {
    await mergeAccountsMeta({ [account.id]: expiry });
  } catch (err) {
    logWarn("gateway", `额度耗尽元数据落盘失败：${account.id.slice(0, 12)}（${err.message || err}）`);
  }
}

async function callGroupUpstream(opts, group) {
  const { bodyBuffer, rawAnthropicBuffer = null, accounts, keyringKey, relay } = opts;
  const sessionKey = sessionKeyFrom(bodyBuffer);
  const bindKey = sessionKey ? `g:${group.id}:${sessionKey}` : null;
  const binding = bindKey ? sessions.get(bindKey) : null;

  if (group.expiryPriority !== false) {
    try {
      await refreshExpiredQuotas(accounts);
    } catch (err) {
      logWarn("gateway", `到期额度自动刷新失败：${err.message || err}`);
    }
  }

  const candidates = [];
  // 自定义渠道成员没有账号：provider 为渠道 id（ch-…）时直接作为候选，用渠道自身凭据。
  const customChannels = await readCustomChannels({ withSecrets: true }).catch(() => []);
  for (let index = 0; index < group.members.length; index++) {
    const member = group.members[index];
    const channel = customChannels.find((c) => c.id === member.provider);
    if (channel) {
      if (channel.enabled === false) continue;
      const hit = channel.models.find((id) => id === member.model);
      if (!hit) continue;
      candidates.push({
        index,
        member,
        customChannel: channel,
        // 自定义渠道无账号：伪造稳定 id 供冷却/粘性绑定使用
        account: { id: `custom:${channel.id}`, provider: channel.id },
      });
      continue;
    }
    // 同上：死号不进候选队列，省出一个尝试槽位（见 excludeQuotaDead）
    const available = excludeQuotaDead(accounts.filter(
      (a) =>
        a.enabled !== false &&
        a.status !== "credential_invalid" &&
        a.provider === member.provider &&
        !isCooling(a.id) &&
        !overAccountBudget(a.id)
    ));
    if (available.length === 0) continue;
    if (group.expiryPriority !== false) {
      // 全账号候选池：先按所有成员的额度到期时间统一排序，失败才尝试全局下一账号。
      for (const account of available) {
        const picked = selectAccount([account], [member.provider], keyringKey, { expiryPriority: true });
        if (picked) candidates.push({ index, member, ...picked });
      }
    } else {
      const picked = selectAccount(available, [member.provider], keyringKey);
      if (picked) candidates.push({ index, member, ...picked });
    }
  }
  if (candidates.length === 0) {
    // 单渠道分组（成员全部来自同一个 provider）直接点名渠道，报错口径与直连一致：
    // 「只有一个渠道的分组」本质就是给直连模型起别名，此时用户该看到
    // 「是哪个渠道、为什么不可用」，而不是一句笼统的「分组暂无可用账号」。
    const memberProviders = [...new Set(group.members.map((m) => m.provider))];
    const diagnose = (message) => withUpstreamContext(
      new UpstreamError(503, "no_available_account", message),
      {
        groupName: group.name,
        provider: memberProviders.length === 1 ? memberProviders[0] : null,
        model: group.members[0]?.model || null,
      },
    );
    if (memberProviders.length === 1) {
      const solo = memberProviders[0];
      if (String(solo).startsWith("ch-")) {
        // 自定义渠道成员没有账号记录（见上方候选循环）：候选为空的真实原因
        // 只能是「渠道不存在 / 已停用 / 模型不在渠道列表」，不能套账号口径。
        const channel = customChannels.find((c) => c.id === solo);
        if (!channel) throw diagnose(`自定义渠道 ${solo} 不存在（可能已删除）`);
        if (channel.enabled === false) throw diagnose(`自定义渠道 ${channel.name || solo} 已停用`);
        throw diagnose(`自定义渠道 ${channel.name || solo} 不含模型 ${group.members[0]?.model || ""}`);
      }
      const providerAccounts = accounts.filter((a) => a.provider === solo && a.enabled !== false);
      if (providerAccounts.length === 0) {
        // 启用账号一个都没有：只能是「账号不存在或被手动停用」——
        // 额度耗尽/冷却的账号 enabled !== false，仍计入 providerAccounts 落到下面分支。
        throw diagnose(`渠道 ${solo} 暂无启用账号（账号不存在或已停用）`);
      }
      // 有启用账号但全被剔出候选池：冷却 / 凭据失效 / 额度耗尽（excludeQuotaDead）。
      throw diagnose(`渠道 ${solo} 暂无可用账号（冷却/凭据失效/额度耗尽）`);
    }
    throw diagnose(`分组 ${group.name} 暂无可用账号（可能正在冷却）`);
  }

  // 「该账号已因 401 强制续期重试过」：每个账号每请求最多续期重试一次，
  // 否则续期后仍是 401 会陷入「刷新→重试→401→刷新」的循环。
  // 必须在本函数内声明——它是 callGroupUpstream 私有的，与单模型路径那个同名 Set 无关
  // （各自管自己这次调用的账号集合）。
  const refreshedOn401 = new Set();
  // 参数修复重试（同非分组路径）：max_tokens 超限 / reasoning_effort 非法的确定性 400，
  // 改参后同成员重发一次，每请求最多一次。
  let paramFixTried = false;

  let ordered = candidates;
  if (group.strategy === "round_robin") {
    // 权重展开成轮转环：权重 3 的成员在一个轮次里出现 3 次。
    const ring = candidates.flatMap((candidate) =>
      Array.from({ length: memberWeight(candidate.member) }, () => candidate)
    );
    const key = `group:${group.id}`;
    const start = (groupCursors.get(key) || 0) % ring.length;
    groupCursors.set(key, start + 1);
    const seen = new Set();
    ordered = [...ring.slice(start), ...ring.slice(0, start)].filter((candidate) => {
      const id = `${candidate.account.id}:${candidate.index}`;
      if (seen.has(id)) return false;
      seen.add(id);
      return true;
    });
  } else if (group.strategy === "weighted") {
    ordered = weightedOrder(candidates);
  } else if (binding) {
    const idx = ordered.findIndex(
      (candidate) => candidate.account.id === binding.accountId && candidate.index === binding.memberIndex
    );
    // 绑定账号已被冷却（内存或落盘）→ 丢弃粘性绑定按权重重排，避免每轮先撞失败账号
    if (idx >= 0 && !isCooling(ordered[idx].account.id) && !accountPersistCooling(ordered[idx].account)) {
      const [bound] = ordered.splice(idx, 1);
      ordered = [bound, ...weightedOrder(ordered)];
    } else if (idx >= 0) {
      sessions.delete(bindKey);
      ordered = weightedOrder(ordered);
    }
  } else {
    ordered = weightedOrder(candidates);
  }
  // 到期优先是跨渠道的绝对主排序；同到期时间按分组配置顺序，不再随机漂移。
  if (group.expiryPriority !== false) {
    ordered = orderByExpiryPriority(ordered, (candidate) => candidate.account, (candidate) => candidate.index);
    // 同 provider 重复成员只合并「账号 + 模型」完全相同的候选，不吞掉该账号的其它模型。
    const seenAccounts = new Set();
    ordered = ordered.filter((candidate) => {
      const key = `${candidate.account.id}::${candidate.member.model}`;
      if (seenAccounts.has(key)) return false;
      seenAccounts.add(key);
      return true;
    });
  }

  let lastError = null;
  // 该成员账号本次失败：粘性绑定不再指回它（与单模型路径 evictBinding 同语义）
  const evictBinding = (account) => {
    if (bindKey && sessions.get(bindKey)?.accountId === account.id) sessions.delete(bindKey);
  };
  // 冷却候选在切片前过滤：否则死号占满前 MAX_ATTEMPTS 个槽位被逐一跳过，
  // 排在后面的健康候选（如 loomy）永远进不了队列 → 全跳完 503「暂无可用成员」。
  const queue = ordered
    .filter((candidate) => !isCooling(candidate.account.id) && !accountPersistCooling(candidate.account))
    .slice(0, MAX_ATTEMPTS);
  // 「本请求已试过的账号」（2026-11-24 审查 P2）：同一账号可能重复入队——
  // 两个 member 同 provider 但不同 model（去重键 id::model）、或 expiryPriority
  // 关闭时同 provider+model 的两个 member。单号渠道不再设冷却后，mid-loop 的
  // isCooling 跳过对它们失效，最坏被真打 MAX_ATTEMPTS 次（4 次）。
  // 自定义渠道用伪造 id（custom:ch-xxx），同样适用。
  const triedAccounts = new Set();
  let attempts = 0;
  for (const candidate of queue) {
    if (isCooling(candidate.account.id) || accountPersistCooling(candidate.account)) continue;
    if (triedAccounts.has(candidate.account.id)) continue;
    if (attempts >= MAX_ATTEMPTS) break;
    attempts += 1;
    triedAccounts.add(candidate.account.id);
    noteDispatch(candidate.account.id);
    const { account, accessToken, refreshToken: rt, needsRefresh, member, index, customChannel } = candidate;

    /**
     * 记录一次失败，并带上「哪个分组的哪个成员/账号」（2026-11-05）。
     * 与非分组路径的 fail() 同义：让调用记录能直接看出失败来源，
     * 而不是只留一个 provider: null。
     */
    const fail = (status, code, message) => withUpstreamContext(
      new UpstreamError(status, code, message),
      {
        // 自定义渠道成员的 family 必须统一成 "custom"（2026-11-05 审计 P2）：
        // 前端按 `row.family === "custom"` 筛自定义渠道记录，若这里给的是
        // 渠道 id（ch-xxx），那条失败记录在筛选视图里就查不到 —— 与下面
        // catch 兜底分支（family: "custom"）口径不一致。
        family: customChannel ? "custom" : (member?.provider || account?.provider || null),
        provider: customChannel ? `custom/${customChannel.id}` : (account?.provider || member?.provider || null),
        channelName: customChannel?.name || null,
        accountId: account?.id || null,
        accountLabel: account?.label || null,
        groupName: group?.name || null,
        relayId: null,
        model: member?.model || null,
      },
    );
    if (customChannel) {
      // 自定义渠道成员：走渠道自身凭据与协议，不参与账号刷新/冷却语义
      try {
        const custom = await callCustomUpstream(opts, {
          channel: customChannel,
          modelId: member.model,
          fullId: `custom/${customChannel.id}/${member.model}`,
        });
        // 渠道内多密钥轮换只处理鉴权/限流/额度/5xx；其余失败状态（400/404…）
        // 会被原样返回——分组层不透传，读出文案切下一个成员（额度文案按 402 语义冷却）。
        if (custom.upstreamResponse.status >= 300) {
          const message = await upstreamErrorMessage(
            custom.upstreamResponse,
            `自定义渠道错误（HTTP ${custom.upstreamResponse.status}）`
          );
          evictBinding(account);
          if (QUOTA_TEXT_RE.test(message)) {
            setCooldown(account.id, dailyQuotaCooldownMs(account, nextDayFourAm()));
            lastError = fail(402, "upstream_quota", message);
          } else {
            lastError = fail(custom.upstreamResponse.status, "upstream_rejected", message);
            logInfo("gateway", `分组 ${group.name} 自定义渠道 ${customChannel.name} HTTP ${custom.upstreamResponse.status}（切下个成员）`, { message });
          }
          continue;
        }
        if (bindKey) {
          sessions.set(bindKey, { accountId: account.id, memberIndex: index, untilMs: Date.now() + SESSION_TTL_MS });
        }
        logInfo("gateway", `分组 ${group.name} → 自定义渠道 ${customChannel.name}/${member.model}`, {
          status: custom.upstreamResponse.status,
        });
        return {
          ...custom,
          modelInfo: {
            family: "custom",
            groupId: group.id,
            groupName: group.name,
            modelId: member.model,
            fullId: `group/${group.name}`,
            providerIds: [customChannel.id],
          },
        };
      } catch (err) {
        evictBinding(account);
        // 4xx 鉴权/请求错误不重试同一个渠道，但仍切下一个成员。
        // 两条分支都要带上诊断 —— 否则自定义渠道失败在记录里又是 provider: null。
        lastError = err instanceof UpstreamError
          ? withUpstreamContext(err, {
              family: "custom",
              provider: `custom/${customChannel?.id || "unknown"}`,
              channelName: customChannel?.name || null,
              accountLabel: null,
              groupName: group?.name || null,
              model: member?.model || null,
            })
          : fail(502, "custom_channel_error", err.message || "自定义渠道不可达");
        continue;
      }
    }
    const provider = getProvider(account.provider);
    if (!provider) continue;

    let token = accessToken;
    // 与非分组路径同一门控：按「有没有续期实现」判，而不是 provider.oauth
    const refreshable = canAutoRefresh(account.provider, refreshMeta(account, accessToken), provider);
    const hasCredential = Boolean(rt)
      || (usesReloginRenewal(account.provider) && refreshable)
      || (TOKEN_ONLY_REFRESH_PROVIDERS.has(account.provider) && Boolean(accessToken));
    if (needsRefresh && hasCredential && refreshable) {
      // 与单模型路径同语义：refresh_token 吊销 → 标记账号失效并冷却换成员，而非整组 500
      let refreshed = null;
      try {
        refreshed = await refreshToken(account.provider, rt, undefined, refreshMeta(account, accessToken));
      } catch (err) {
        if (err?.code === "credential_invalid") {
          evictBinding(account);
          await markAccountInvalid(account, opts.persistAccountPatch, err.message);
          setCooldown(account.id, 300_000);
          lastError = fail(401, "upstream_auth", err.message);
          continue;
        }
        evictBinding(account);
        setCooldown(account.id, 30_000);
        lastError = fail(502, "upstream_error", err.message || "令牌刷新失败");
        continue;
      }
      if (refreshed) {
        // ★ 2026-12-04（批 A 审查 P2-2）：会话型渠道（StepCode）的续期结果只带 metaPatch，不带模型 key。
        //      原写法无条件替换会把 token 变成 undefined（`Bearer undefined`）；其它渠道的结果都带 accessToken，行为不变。
        if (refreshed.accessToken) token = refreshed.accessToken;
        if (opts.persistAccountPatch) await opts.persistAccountPatch(account.id, refreshed);
      }
    }

    // catpaw 走专用通道（chat: null），chatUrl 在它的分支里不使用；
    // 提前算 URL 必须先判空，否则 catpaw 排在分组首位时请求直接 500。
    const memberModelInfo = resolveModel(`${member.provider}/${member.model}`);
    const isAnthropic = provider.id === "kimicode"
      ? memberModelInfo?.format === "anthropic"
      : memberModelInfo?.format === "anthropic" || provider.chat?.format === "anthropic";
    // 同非分组路径：内部 cache_control 承载字段只对 Anthropic 形上游有意义
    const outboundBuffer = isAnthropic ? bodyBuffer : stripCacheControlBuffer(bodyBuffer);
    const chatUrl = provider.id === "kimicode"
      ? kimiCodeMessagesUrl(account.meta || {}, { betaApi: memberModelInfo?.betaApi === true })
      : provider.chat
        ? (isAnthropic && provider.chat.anthropicBaseUrl ? provider.chat.anthropicBaseUrl : provider.chat.baseUrl)
        : null;
    const upstreamSessionId = String(account.provider).startsWith("zcode")
      ? resolveZcodeSessionId(opts.clientSessionId, sessionKey, account.id)
      : "";
    if (provider.id === "catpaw") {
      // 请求体超限是请求级确定性失败：不冷却成员、不占尝试槽位，直接切下一成员
      if (outboundBuffer.length > CATPAW_MAX_BODY_BYTES) {
        evictBinding(account);
        lastError = fail(413, "upstream_request_too_large", "请求体超过 CatPaw 上游大小限制，已跳过该渠道");
        continue;
      }
      // 同上：requestAborted 不是 AbortSignal，先翻译成真正的 controller.signal
      const catpawAbort = bindClientAbort(opts.requestAborted);
      try {
        // 分组路径同非分组路径：catpaw 也要吃账号中继作用域。
        const catpawRelay = await resolveChatRelay(account, relay);
        const catpawFetch = catpawRelay
          ? (url, init) => relayFetch(catpawRelay, url, init)
          : null;
        const upstreamResponse = await runWithRelayFetch(
          catpawFetch,
          () => callCatpawChat({
            token,
            uid: account.meta?.uid,
            bodyBuffer: outboundBuffer,
            modelId: member.model,
            signal: catpawAbort.signal,
          }),
          { relayId: catpawRelay?.id || null, provider: "catpaw" },
        );
        await clearPersistedCooldown(account, opts);
        return {
          upstreamResponse,
          account,
          modelInfo: {
            family: "catpaw",
            groupId: group.id,
            groupName: group.name,
            modelId: member.model,
            fullId: `group/${group.name}`,
            providerIds: [account.provider],
          },
          provider,
          relay: catpawRelay,
        };
      } catch (err) {
        // 客户端主动断开：不冷却成员，直接结束整组尝试
        if (catpawAbort.isAborted()) {
          lastError = fail(499, "client_closed_request", "客户端已断开");
          break;
        }
        const status = Number(err?.status || err?.statusCode) || 502;
        const message = err?.message || "CatPaw 上游失败";
        evictBinding(account);
        if (status === 413) {
          // 请求体超限：请求级确定性失败，不冷却成员（小请求体仍可用），切下一成员
          lastError = fail(413, "upstream_request_too_large", "请求体超过 CatPaw 上游大小限制");
          continue;
        }
        if (status === 402 || QUOTA_TEXT_RE.test(message)) {
          await recordGroupQuotaExhaustion(account, group);
          setCooldown(account.id, dailyQuotaCooldownMs(account, nextDayFourAm()));
              lastError = fail(402, "upstream_quota", message);
        } else if (status === 401 || status === 403) {
          setCooldown(account.id, status === 401 ? 60_000 : 5 * 60_000);
          lastError = fail(status, "upstream_auth", message);
        } else if (status === 429) {
          // 429 分两种：额度用完 → 冷却到该号自己的重置时刻；真·限流 → 60 秒。
          // 适配器抛错时可以用 err.quotaExhausted = true 显式标注（见
          // isQuotaExhaustion429 的注释），这里一并认。
          if (isRiskControl429(message)) {
            const riskMs = riskCooldownMs(account.provider);
            setCooldown(account.id, riskMs);
            lastError = fail(429, "upstream_rate_limited", message);
            logInfo("gateway", `上游 429 风控/额度窗口：${account.id.slice(0, 12)}（冷却 ${Math.round(riskMs / 60_000)} 分钟，至窗口结束）`);
          } else if (err?.quotaExhausted === true || isQuotaExhaustion429(account)) {
            setCooldown(account.id, quotaExhaustedCooldownMs(account));
            lastError = fail(429, "upstream_quota", message);
            logInfo("gateway", `上游 429 额度用完：${account.id.slice(0, 12)}（冷却至该号额度重置时刻）`);
          } else {
            setCooldown(account.id, 60_000);
            lastError = fail(429, "upstream_rate_limited", message);
          }
        } else if (status >= 500) {
          setCooldown(account.id, 60_000);
          lastError = fail(status, "upstream_unavailable", message);
        } else {
          setCooldown(account.id, 30_000);
          lastError = fail(status, "catpaw_error", message);
        }
        continue;
      } finally {
        catpawAbort.dispose();
      }
    }
    let special;
    let specialRelay = null;
    try {
      const outcome = await callSpecialWithRelay({
        provider,
        token,
        refreshToken: rt,
        account,
        bodyBuffer: outboundBuffer,
        modelId: member.model,
        modelFormat: memberModelInfo?.format,
        persistAccount: opts.persistAccountPatch
          ? (patch) => opts.persistAccountPatch(account.id, patch)
          : null,
        requestAborted: opts.requestAborted || null,
        // 与直连路径同义：剥离前的原始体，仅供 amazonquick 读取
        rawBodyBuffer: bodyBuffer,
      }, relay);
      special = outcome.response;
      specialRelay = outcome.relay;
    } catch (err) {
      const outcome = await classifySpecialThrownError({
        err,
        account,
        group,
        requestAborted: opts.requestAborted || null,
        fail,
        evictBinding: () => evictBinding(account),
      });
      lastError = outcome.error;
      if (outcome.action === "break") break;
      continue;
    }
    // 专用通道成员的 401 → 强制续期 → 重试一次（与非分组路径同语义）。
    // 这些渠道（minimax/trae/qoder/cline/autoclaw/accio/codearts/antigravity/
    // orcaterm/xiaohuanxiong…）全部 chat: null，只会走到这里；不补这一段，
    // 分组里用它们时 401 依然会把健康账号直接判成 credential_invalid。
    if (special && special.status === 401 && refreshable && !refreshedOn401.has(account.id)) {
      refreshedOn401.add(account.id);
      const forced = await forceRefreshOn401(account, rt, token, opts.persistAccountPatch, opts.oauthRefreshFetch || null);
      if (forced?.invalid) {
        evictBinding(account);
        await markAccountInvalid(account, opts.persistAccountPatch, forced.message);
        setCooldown(account.id, 300_000);
        lastError = fail(401, "upstream_auth", forced.message);
        continue;
      }
      if (forced?.accessToken) {
        token = forced.accessToken;
        logInfo("gateway", `上游 401，已强制续期并重试：${account.id.slice(0, 12)}`);
        // 旧 401 响应的 body 不会有人读：先取消，归还该账号的并发槽。
        try { await special.body?.cancel(); } catch {}
        try {
          const retried = await callSpecialWithRelay({
            provider,
            token,
            refreshToken: rt,
            account,
            bodyBuffer: outboundBuffer,
            modelId: member.model,
            modelFormat: memberModelInfo?.format,
            persistAccount: opts.persistAccountPatch
              ? (patch) => opts.persistAccountPatch(account.id, patch)
              : null,
            requestAborted: opts.requestAborted || null,
            // 分组路径同非分组路径：401 强刷后的重试也要带剥离前的原始体
            // （amazonquick 的 thinking.budget_tokens 只在那里；第 2 批审查 P1）。
            rawBodyBuffer: bodyBuffer,
          }, relay);
          special = retried.response;
          specialRelay = retried.relay;
        } catch (err) {
          const outcome = await classifySpecialThrownError({
            err,
            account,
            group,
            requestAborted: opts.requestAborted || null,
            fail,
            evictBinding: () => evictBinding(account),
          });
          lastError = outcome.error;
          if (outcome.action === "break") break;
          continue;
        }
      }
    }
    if (special) {
      if (special.status >= 200 && special.status < 300) {
        // kimiwork 上游是 Anthropic Messages：响应先归一成 OpenAI 形（同主路径）
        const upstreamResponse = provider.id === "kimiwork"
          ? normalizeAnthropicUpstream(special, member.model)
          : special;
        await clearPersistedCooldown(account, opts);
        return {
          upstreamResponse,
          account,
          modelInfo: {
            family: provider.family,
            groupId: group.id,
            groupName: group.name,
            modelId: member.model,
            fullId: `group/${group.name}`,
            providerIds: [account.provider],
          },
          provider,
          relay: specialRelay,
        };
      }
      // 上游任何报错都切下一个成员：错误文案先读出来，已知账号级失败按冷却语义处理，
      // 其余（含用 400 承载「积分不足」的渠道）按文案分流，请求级失败不冷却。
      const message = await upstreamErrorMessage(special, `上游错误（HTTP ${special.status}）`);
      evictBinding(account);
      // 中继拒绝目标：非账号问题，不冷却、不切成员（切了走同一中继照样被拒）。
      // 与主路径同语义：直接抛出，避免白跑 MAX_ATTEMPTS 次中继往返。
      if (specialRelay && isRelayRejection(special)) {
        logWarn("relay", `中继拒绝目标：${specialRelay.id || specialRelay.url}`);
        throw new UpstreamError(
          502,
          "relay_target_rejected",
          relayRejectionHint(specialRelay.name || specialRelay.id || "该中继"),
        );
      }
      // 软提示：旧版中继无 x-relay-error 头，仅按文案猜，不影响分流。
      if (specialRelay && isLikelyOldRelayRejection(specialRelay, special.status, message)) {
        logWarn("relay", `响应疑似来自旧版中继（无 x-relay-error 头）：${specialRelay.id || specialRelay.url}，如报 invalid target 请重新部署该中继`);
      }
      // ── 渠道声明「要求人工验证，换号/换成员都没用」时直接抛出（2026-11-25）──
      // 与非分组路径（callChatUpstream 里同名分支）**同一语义**：x-refused 是
      // 出口级风控（Accio 拦截页 503 / 豆包风控验证码 429），逐个成员重试只会
      // 让每个成员各撞一次、各冷却一轮，把全组打成「暂无可用账号」。
      // 重试没有意义的事只失败一次：这里不 setCooldown、不 continue，直接抛。
      const refused = special.headers.get?.("x-refused");
      if (refused) {
        logWarn("gateway", `渠道声明拒绝重试（${refused}），停止换号：${message.slice(0, 140)}`);
        throw new UpstreamError(
          special.status === 429 ? 429 : 403,
          "upstream_refused",
          message || "上游要求人工验证，重试与换号均无效",
        );
      }
      if (special.status === 401) {
        lastError = await handleUnrecoverable401(account, hasCredential, opts, {
          evict: () => evictBinding(account),
          message,
        });
      } else if (special.status === 429) {
        // 429 分两种：CodeBuddy 是额度用完 → 冷却到该号自己的重置时刻；
        // 其余渠道按 retry-after。详见 isQuotaExhaustion429() 的注释。
        if (isRiskControl429(message)) {
          const riskMs = riskCooldownMs(account.provider);
          setCooldown(account.id, riskMs);
          lastError = fail(429, "upstream_rate_limited", message);
          logInfo("gateway", `上游 429 风控/额度窗口：${account.id.slice(0, 12)}（冷却 ${Math.round(riskMs / 60_000)} 分钟，至窗口结束）`);
        } else if (isQuotaExhaustion429(account, special)) {
          setCooldown(account.id, quotaExhaustedCooldownMs(account));
          lastError = fail(429, "upstream_quota", message);
          logInfo("gateway", `上游 429 额度用完：${account.id.slice(0, 12)}（冷却至该号额度重置时刻）`);
        } else {
          setCooldown(account.id, retryAfterMs(special));
          lastError = fail(429, "upstream_rate_limited", message);
        }
      } else if (special.status === 402 || QUOTA_TEXT_RE.test(message)) {
        await recordGroupQuotaExhaustion(account, group);
        setCooldown(account.id, dailyQuotaCooldownMs(account, nextDayFourAm()));
          lastError = fail(402, "upstream_quota", message);
      } else if (special.status === 403) {
        setCooldown(account.id, 5 * 60_000);
        lastError = fail(403, "upstream_forbidden", message);
      } else if (special.status >= 500) {
        setCooldown(account.id, 60_000);
        lastError = fail(special.status, "upstream_unavailable", message);
      } else {
        lastError = fail(special.status, "upstream_rejected", message);
        logInfo("gateway", `分组 ${group.name} 上游 ${special.status}：${account.id.slice(0, 12)}（切下个成员）`, { message });
      }
      continue;
    }
    // 同非分组路径的 P1-3 安全网：分组里的成员渠道若 chat:null 且无专用适配器，
    // 明确报「尚未接入对话适配」并切下一个成员（不冷却）。见上方长注释。
    if (!chatUrl) {
      lastError = fail(501, "chat_adapter_missing", `渠道 ${provider.id} 尚未接入对话适配`);
      logWarn("gateway", `分组 ${group.name}：渠道 ${provider.id} 未声明 chat 端点且无专用适配器，已跳过（不冷却）`);
      continue;
    }
    let upstreamBody;
    if (isAnthropic) {
      const anthropicBody = buildAnthropicUpstreamBody({
        rawAnthropicBuffer,
        bodyBuffer,
        modelId: member.model,
        provider,
        account,
      });
      upstreamBody = Buffer.from(JSON.stringify(anthropicBody), "utf8");
    } else {
      upstreamBody = replaceModelInBody(sanitizeToolPairing(outboundBuffer), member.model);
    }
    // 同非分组路径：codebuddy 渠道需规避 WAF 的 DeepSeek Harness 关键词拦截
    if (String(account.provider).startsWith("codebuddy-")) {
      upstreamBody = sanitizeDshBuffer(upstreamBody);
    }
    if (provider.chat?.forceStream && provider.chat.format === "openai") {
      try {
        const forced = JSON.parse(upstreamBody.toString("utf8"));
        forced.stream = true;
        upstreamBody = Buffer.from(JSON.stringify(forced), "utf8");
      } catch {
        // 保持原样，交给上游判断
      }
    }

    // 与专用通道路径共用 resolveChatRelay：两条路径必须对「mock 中继」同口径，
    // 否则同一份演示数据会在通用渠道生效、在专用渠道被跳过。
    const effectiveRelay = await resolveChatRelay(account, relay);
    const doFetch = effectiveRelay
      ? (url, init) => relayFetch(effectiveRelay, url, init)
      : (url, init) => directFetch(url, init);

    // 声明在 performFetch 外层：3012 清桶在响应处理里读 captchaEgress，
    // 声明进函数内部会让响应处理拿到 ReferenceError（2026-11-05 事故根因）。
    // 出口必须与本次请求一致，否则 token 绑的 IP 与请求 IP 不符 → 3012
    // （详见非分组路径同名位置的说明）。
    //
    // 同非分组路径：captchaHeaders 提到外层后必须在每次调用开头重置，
    // 否则 401 续期重试会复用上一次的旧验证码头。
    let captchaHeaders = {};
    let captchaEgress = "";
    // 与非分组路径同一套：发一次请求（可换 token 重发），支持 401 后续期重试
    const performFetch = async (tokenValue, bodyOverride = null) => {
      captchaHeaders = {};
      const clientAbort = bindClientAbort(opts.requestAborted);
      const timeoutAbort = new AbortController();
      let timedOut = false;
      const timeout = setTimeout(() => {
        timedOut = true;
        timeoutAbort.abort(new DOMException("Upstream headers timeout", "TimeoutError"));
      }, FIRST_BYTE_TIMEOUT_MS);
      try {
        // Z.AI Coding Plan（JWT）通道要求阿里云无痕验证参数，否则上游按风控拒绝。
        const tokenStr = String(tokenValue || "");
        const isJwt = tokenStr.split(".").length === 3 && !tokenStr.includes(" ");
        if (account.provider === "zcode-zai" && isJwt) {
          const egressProxy = captchaEgressProxy(effectiveRelay);
          if (egressProxy === null) {
            logWarn("captcha", "本次请求走 HTTP 中继，Chromium 无法使用该通道，跳过验证码");
          } else {
            captchaEgress = egressProxy;
            const verify = await getVerifyParam(egressProxy);
            if (verify) captchaHeaders = { [CAPTCHA_HEADER]: verify };
          }
        }
        // ZCode 系渠道（bigmodel/zai）：服务端会把开放平台端点改写到
        // zcode.z.ai/api/v1/ultra（并改用 X-Zcode-Authorization）。打旧端点照样
        // 200，但前缀缓存命中率塌到 0~20%（2026-10-25 实测）。映射表由上游下发，
        // 失败 fail-open 保持原 URL。见 gateway/zcode-endpoint.js。
        let fetchUrl = chatUrl;
        let zcodeAuthHeader = null;
        if (String(account.provider).startsWith("zcode")) {
          const routed = await routeZcodeUrl(chatUrl, tokenValue, account.meta || {});
          fetchUrl = routed.url;
          zcodeAuthHeader = routed.authHeader;
        }
        const response = await fetchCodeBuddyWithChannelFallback(doFetch, fetchUrl, {
          method: "POST",
          headers: {
            ...headersFor(provider, tokenValue, account.meta, upstreamSessionId),
            ...(account.provider.startsWith("codebuddy-") ? codebuddyConversationHeaders(sessionKey, account.meta, tokenValue, provider.host) : {}),
            ...(isAnthropic && (provider.id === "opencode-zen" || provider.id === "opencode-go" || provider.id === "mimo-plan")
              ? { "x-api-key": tokenValue, "anthropic-version": "2023-06-01" }
              : {}),
            ...captchaHeaders,
            // 端点映射指定的鉴权头（如 X-Zcode-Authorization），与原有头并存
            ...(zcodeAuthHeader ? { [zcodeAuthHeader]: tokenValue } : {}),
            "Content-Type": "application/json",
            Accept: "text/event-stream",
          },
          body: bodyOverride || upstreamBody,
          signal: AbortSignal.any([clientAbort.signal, timeoutAbort.signal]),
        }, account.provider);
        return response;
      } catch {
        if (clientAbort.isAborted()) {
          throw fail(499, "client_closed_request", "客户端已断开");
        }
        evictBinding(account);
        setCooldown(account.id, 30_000);
        lastError = timedOut
          ? fail(504, "upstream_timeout", "上游首字节超时")
          : fail(502, "upstream_error", "上游不可达");
        return null;
      } finally {
        clearTimeout(timeout);
        clientAbort.dispose();
      }
    };

    let res = await performFetch(token);
    if (!res) continue;

    // ── 3012 风控 / 验证码失效 → 清该出口的桶（2026-11-04）──────────
    // 上游判「unusual activity」时，池里剩下的 token 也已不可信。
    // 不清的话会继续把旧 token 打出去，持续 3012 直到 TTL（90s×2 枚）自然过期。
    // 参考项目在 gateway 里做 captcha_manager.invalidate()，这里对应实现。
    if (captchaEgress && (res.status === 403 || res.status === 400)) {
      try {
        const peek = await res.clone().text();
        if (/3012|unusual\s+activity/i.test(peek)) {
          invalidateCaptchaPool(captchaEgress);
          logWarn("captcha", `上游判 unusual activity（3012），已清 ${captchaEgress} 出口的验证码池`);
        }
      } catch {
        // 读不到 body 就算了，不影响主流程
      }
    }

    // 401 → 强制续期 → 重试一次（与非分组路径同语义，理由见那边的注释）。
    // 分组路径此前同样是「401 直接判账号失效」，会把可续期的账号永久停用。
    if (res.status === 401 && refreshable && !refreshedOn401.has(account.id)) {
      refreshedOn401.add(account.id);
      const forced = await forceRefreshOn401(account, rt, token, opts.persistAccountPatch, opts.oauthRefreshFetch || null);
      if (forced?.invalid) {
        evictBinding(account);
        await markAccountInvalid(account, opts.persistAccountPatch, forced.message);
        setCooldown(account.id, 300_000);
        lastError = fail(401, "upstream_auth", forced.message);
        continue;
      }
      if (forced?.accessToken) {
        token = forced.accessToken;
        logInfo("gateway", `上游 401，已强制续期并重试：${account.id.slice(0, 12)}`);
        const retried = await performFetch(token);
        if (!retried) continue;
        res = retried;
      }
    }

    // 确定性参数 400：按上游给的界改写出站体后同成员重发一次（同非分组路径）。
    if (res.status === 400 && !paramFixTried) {
      let fix = null;
      try {
        fix = paramFixFrom400(await upstreamErrorMessage(res.clone(), ""));
      } catch {
        fix = null;
      }
      const fixed = fix && applyParamFixToBody(upstreamBody, fix);
      if (fixed) {
        paramFixTried = true;
        logInfo("gateway", `分组 ${group.name} 上游 400 参数修复重试：${account.id.slice(0, 12)}`);
        const retried = await performFetch(token, fixed);
        if (!retried) continue;
        res = retried;
      }
    }

    if (res.status === 401) {
      lastError = await handleUnrecoverable401(account, hasCredential, opts, {
        evict: () => evictBinding(account),
        message: "上游鉴权失败",
      });
      continue;
    }
    if (res.status === 429) {
      evictBinding(account);
      // 429 分两种：额度用完 → 冷却到该号自己的重置时刻；真·限流 → retry-after。
      // 判据三层见非分组路径同名分支的注释（适配器标记 > 渠道白名单 > 响应文案）。
      const limitedText = await res.text().catch(() => "");
      // 风控临时限制（小浣熊 200109「几小时后自动解除」）先判：按普通
      // 限流只冷却 60s 会让引擎每分钟重打同一个被封的号。
      if (isRiskControl429(limitedText)) {
        const riskMs = riskCooldownMs(account.provider);
        setCooldown(account.id, riskMs);
        lastError = fail(429, "upstream_rate_limited", "上游风控临时限制账号");
        logInfo("gateway", `上游 429 风控/额度窗口：${account.id.slice(0, 12)}（冷却 ${Math.round(riskMs / 60_000)} 分钟，至窗口结束）`);
        continue;
      }
      const textSaysQuota = QUOTA_TEXT_RE.test(limitedText);
      if (isQuotaExhaustion429(account, res) || textSaysQuota) {
        setCooldown(account.id, quotaExhaustedCooldownMs(account));
        lastError = fail(429, "upstream_quota", "上游日额度已用完（冷却至次日）");
        logInfo("gateway", `上游 429 额度用完：${account.id.slice(0, 12)}（${textSaysQuota ? "按响应文案判定，" : ""}冷却至该号额度重置时刻）`);
      } else {
        setCooldown(account.id, retryAfterMs(res));
        lastError = fail(429, "upstream_rate_limited", "上游限流");
      }
      continue;
    }
    if (res.status === 402) {
      evictBinding(account);
      await recordGroupQuotaExhaustion(account, group);
      setCooldown(account.id, dailyQuotaCooldownMs(account, nextDayFourAm()));
      lastError = fail(402, "upstream_quota", "上游额度不足");
      continue;
    }
    if (res.status === 403) {
      evictBinding(account);
      setCooldown(account.id, 5 * 60_000);
      lastError = fail(403, "upstream_forbidden", "上游拒绝访问");
      continue;
    }
    if (res.status === 400) {
      evictBinding(account);
      const message = await upstreamErrorMessage(res, `上游错误（HTTP 400，${account.provider}）`);
      const pairing = /11148|tool calls and tool results do not match/i.test(message);
      if (QUOTA_TEXT_RE.test(message)) {
        await recordGroupQuotaExhaustion(account, group);
        const retryMs = retryAfterMs(res, 0);
        setCooldown(account.id, retryMs > 0 ? retryMs : dailyQuotaCooldownMs(account, nextDayFourAm()));
          lastError = fail(402, "upstream_quota", message);
      } else {
        const retryMs = pairing ? 0 : retryAfterMs(res, 0);
        if (retryMs > 0) setCooldown(account.id, retryMs);
        lastError = fail(400, "upstream_rejected", message);
        logInfo("gateway", `分组 ${group.name} 上游 400：${account.id.slice(0, 12)}（切下个成员）`, { message });
      }
      continue;
    }
    if (res.status >= 500) {
      evictBinding(account);
      setCooldown(account.id, 60_000);
      lastError = fail(res.status, "upstream_unavailable", "上游临时不可用");
      continue;
    }
    if (res.status >= 300) {
      // 兜底：任何未列举的上游报错（3xx/404/409/422…）同样切下一个成员，不透传给客户端
      evictBinding(account);
      const message = await upstreamErrorMessage(res, `上游错误（HTTP ${res.status}）`);
      if (QUOTA_TEXT_RE.test(message)) {
        await recordGroupQuotaExhaustion(account, group);
        const retryMs = retryAfterMs(res, 0);
        setCooldown(account.id, retryMs > 0 ? retryMs : dailyQuotaCooldownMs(account, nextDayFourAm()));
          lastError = fail(402, "upstream_quota", message);
      } else {
        lastError = fail(res.status, "upstream_rejected", message);
        logInfo("gateway", `分组 ${group.name} 上游 ${res.status}：${account.id.slice(0, 12)}（切下个成员）`, { message });
      }
      continue;
    }

    cooldowns.delete(account.id);
    clearSoloFailureStreak(account.id);
    if (bindKey) {
      sessions.set(bindKey, { accountId: account.id, memberIndex: index, untilMs: Date.now() + SESSION_TTL_MS });
    }
    logInfo("gateway", `分组 ${group.name} → ${account.provider}/${member.model}`, {
      status: res.status,
      relay: effectiveRelay?.id || null,
    });
    const normalizedRawGroup = isAnthropic ? normalizeAnthropicUpstream(res, member.model) : res;
    // 分组里若含 OpenDesign 成员，同样要归一化 tool_calls（否则并行调用参数仍会拼一起）
    const normalized = account?.provider === "opendesign"
      ? await wrapOpenDesignResponse(normalizedRawGroup)
      : normalizedRawGroup;
    await clearPersistedCooldown(account, opts);
    return {
      upstreamResponse: normalized,
      account,
      modelInfo: {
        family: providerMeta(account.provider)?.family || "group",
        groupId: group.id,
        groupName: group.name,
        modelId: member.model,
        fullId: `group/${group.name}`,
        providerIds: [account.provider],
      },
      provider,
      relay: effectiveRelay || null,
    };
  }

  // 兜底（循环零次或全部成员失败后 lastError 仍为空）：落盘冷却的账号会进
  // 候选构建（1690 分支只过滤内存冷却），到循环里才被 accountPersistCooling
  // 跳过 —— 全跳完时 lastError 为 null 落到这里，此前是裸 throw「暂无可用成员」，
  // 单渠道分组同样该点名渠道（2026-11-24 线上受控实验实测该路径 2ms 出旧文案）。
  if (!lastError) {
    const memberProviders = [...new Set(group.members.map((m) => m.provider))];
    if (memberProviders.length === 1) {
      const solo = memberProviders[0];
      lastError = withUpstreamContext(
        new UpstreamError(503, "no_available_account", `渠道 ${solo} 暂无可用账号（冷却/凭据失效/额度耗尽）`),
        { groupName: group.name, provider: solo, model: group.members[0]?.model || null },
      );
    } else {
      lastError = withUpstreamContext(
        new UpstreamError(503, "no_available_account", `分组 ${group.name} 暂无可用成员`),
        { groupName: group.name, model: group.members[0]?.model || null },
      );
    }
  }
  throw lastError;
}

/** 自定义接口渠道：任意 OpenAI / Anthropic 兼容第三方网关。
 *
 * 一个渠道可配多把密钥（轮换 / 多额度）。调度策略：
 *   按顺序尝试每把 key；鉴权失败(401/403)、限流(429)、额度(402)、5xx 换下一把；
 *   其它 4xx 属于请求级错误，换 key 也不会成功，直接返回。
 * 全部失败时抛最后一个错误，并带上尝试过的密钥数。
 */
async function callCustomUpstream(opts, { channel, modelId, fullId }) {
  const { bodyBuffer, relay: globalRelay } = opts;
  const isAnthropic = channel.protocol === "anthropic";
  let body;
  try {
    body = JSON.parse(bodyBuffer.toString("utf8"));
  } catch {
    throw new UpstreamError(400, "bad_request", "请求体不是合法 JSON");
  }
  let upstreamBody;
  if (isAnthropic) {
    const anthropic = openAIToAnthropicRequest({ ...body, model: modelId }, { forceStream: true });
    anthropic.model = modelId;
    anthropic.stream = true;
    upstreamBody = Buffer.from(JSON.stringify(anthropic), "utf8");
  } else {
    // 自定义渠道按 protocol 区分：anthropic 走上面的还原，openai 形同样要清掉承载字段
    upstreamBody = replaceModelInBody(sanitizeToolPairing(stripCacheControlBuffer(bodyBuffer)), modelId);
  }
  const base = channel.baseUrl.replace(/\/+$/, "");
  const url = /\/chat\/completions$|\/messages$/.test(base)
    ? base
    : `${base}${isAnthropic ? "/messages" : "/chat/completions"}`;

  const keyEntries = Array.isArray(channel.apiKeys) && channel.apiKeys.length > 0
    ? channel.apiKeys
    : channel.apiKey ? [{ apiKey: channel.apiKey, label: "" }] : [];
  // 没有配置密钥也要发一次（部分自建网关无需鉴权）
  const attempts = keyEntries.length > 0 ? keyEntries : [{ apiKey: null, label: "" }];

  // 出网通道（2026-11-04）：自定义渠道的上游是任意第三方网关，国内常被墙。
  // 优先级与内置渠道一致：渠道绑定的中继 → 全局默认中继 → 直连。
  // 注意这里没有「账号」概念，relayId 存在渠道记录上。
  const customRelay = await resolveChatRelay(
    { relayId: channel.relayId || null, relayIp: null },
    globalRelay || null,
  );
  const doFetch = customRelay
    ? (u, init) => relayFetch(customRelay, u, init)
    : (u, init) => directFetch(u, init);

  let lastError = null;
  for (let i = 0; i < attempts.length; i++) {
    const entry = attempts[i];
    const headers = {
      "Content-Type": "application/json",
      Accept: "text/event-stream",
      ...(isAnthropic ? { "anthropic-version": "2023-06-01" } : {}),
    };
    if (entry.apiKey) {
      if (channel.auth === "x-api-key") headers["x-api-key"] = entry.apiKey;
      else headers.Authorization = `Bearer ${entry.apiKey}`;
    }

    let res;
    const clientAbort = bindClientAbort(opts.requestAborted);
    try {
      res = await doFetch(url, { method: "POST", headers, body: upstreamBody, signal: AbortSignal.any([AbortSignal.timeout(300_000), clientAbort.signal]) });
    } catch (err) {
      if (clientAbort.isAborted()) {
        throw withUpstreamContext(
          new UpstreamError(499, "client_closed_request", "客户端已断开"),
          {
            family: "custom",
            provider: `custom/${channel.id}`,
            channelName: channel.name || null,
            accountId: null,
            accountLabel: `密钥 ${i + 1}`,
            groupName: null,
            relayId: null,
            model: modelId,
          },
        );
      }
      // 自定义渠道也要带诊断（同下面的状态码分支）
      lastError = withUpstreamContext(
        new UpstreamError(502, "custom_channel_error", err.message || "自定义渠道不可达"),
        {
          family: "custom",
          provider: `custom/${channel.id}`,
          channelName: channel.name || null,
          accountId: null,
          accountLabel: `密钥 ${i + 1}`,
          groupName: null,
          relayId: null,
          model: modelId,
        },
      );
      continue;
    } finally {
      clientAbort.dispose();
    }

    // 中继自己拒绝该目标（白名单是旧实例 / token 不对 / 出口 IP 不在池里）：
    // 与内置渠道同语义，直接说清楚，而不是当成「密钥不可用」去换下一把。
    //
    // ── 必须放在 retryable 判断之前（2026-11-04 审计 P1）────────────
    // 中继的三类拒绝都是 400/403：
    //   · 400 invalid target   —— 白名单没放行这个域名
    //   · 403 unauthorized     —— RELAY_TOKEN 不匹配
    //   · 403 ip not allowed   —— 出口 IP 不在 RELAY_IPS 池里
    // 而 retryable 恰好包含 401/403，所以原先写在 !retryable 内的这个分支，
    // 对 403 永远不生效：请求会落进「鉴权失败 → 换下一把 key」循环，
    // 把 8 把 key 全部轮空后报「自定义渠道鉴权失败」。用户去换 key 永远修不好。
    // 400 因为不在 retryable 里反而能命中——同一个缺陷对两种状态码表现不同，
    // 这类「部分生效」的分支最难排查，所以判断必须前置。
    if (customRelay && isRelayRejection(res)) {
      throw new UpstreamError(
        502,
        "relay_target_rejected",
        relayRejectionHint(customRelay.name || customRelay.id || "该中继"),
      );
    }

    const retryable = res.status === 401 || res.status === 403 || res.status === 429 || res.status === 402 || res.status >= 500;
    if (!retryable) {
      if (attempts.length > 1 && i > 0) {
        logInfo("gateway", `自定义渠道 ${channel.name} 第 ${i + 1}/${attempts.length} 把密钥可用`);
      }
      const normalized = isAnthropic ? normalizeAnthropicUpstream(res, modelId) : res;
      return {
        upstreamResponse: normalized,
        account: null,
        modelInfo: { family: "custom", modelId, fullId, providerIds: ["custom"] },
        provider: { id: "custom", family: "custom", label: channel.name, chat: { format: channel.protocol } },
        relay: customRelay || null,
      };
    }

    const why = res.status === 401 || res.status === 403
      ? "鉴权失败"
      : res.status === 429 ? "限流" : res.status === 402 ? "额度不足" : "上游不可用";
    // 自定义渠道也要带诊断：否则记录里同样是 provider: null，查不出是哪个渠道
    lastError = withUpstreamContext(
      new UpstreamError(
        res.status === 401 || res.status === 403 ? 502 : res.status,
        res.status === 401 || res.status === 403 ? "custom_channel_auth" : "custom_channel_error",
        `自定义渠道${why}（密钥 ${i + 1}/${attempts.length}）`,
      ),
      {
        family: "custom",
        provider: `custom/${channel.id}`,
        channelName: channel.name || null,
        accountId: null,
        accountLabel: `密钥 ${i + 1}`,
        groupName: null,
        relayId: customRelay?.id || null,
        model: modelId,
      },
    );
    try { await res.body?.cancel(); } catch { /* ignore */ }
    if (attempts.length > 1) {
      logInfo("gateway", `自定义渠道 ${channel.name} 密钥 ${i + 1}/${attempts.length} ${why}，换下一把`);
    }
  }
  throw lastError || new UpstreamError(502, "custom_channel_error", "自定义渠道不可达");
}

/**
 * 解析账号级中继并包成 relayFetch 通道。
 *
 * ── 为什么在这里做，而不是在每个适配器里 ──────────────────────────
 * 26 个专用通道适配器（chat: null 的那批）内部直接调 directFetch，
 * 没有接收中继的形参。逐个改会造成「绑定生效但某个子请求仍直连」的
 * 隐性漏洞（适配器内部往往有 2~10 个调用点，分布在私有函数里）。
 *
 * 这里返回的 fetcher 交给 runWithRelayFetch 建立作用域后，作用域内
 * 任何 directFetch（含动态 import 的子模块）自动改走中继。
 *
 * 返回 null 表示本次不用中继（未绑定 / 中继停用 / 中继存储不可读），
 * 调用方据此建立「显式直连」作用域，仍保证 OAuth 续期走严格直连。
 */
async function resolveChatRelay(account, globalRelay) {
  return resolveAccountRelay(account, globalRelay);
}

/**
 * 解析账号级中继：账号绑定优先，其次全局中继，最后套上出口 IP 覆盖。
 *
 * ── mock 检查放在这里（2026-11-04，审计 P1）─────────────────────
 * 原先只有 resolveChatRelay 过滤 mock 中继，resolveAccountRelay 不过滤，
 * 导致「设了全局 mock 中继」时：专用通道走直连、通用通道（codebuddy/zcode
 * 等）却会把真实凭据 POST 到演示 URL。同一份配置两种行为，且危险的那个
 * 是静默的。现在把判定下沉到唯一的解析入口，所有渠道同口径。
 *
 * 返回 null 表示本次不用中继。
 */
async function resolveAccountRelay(account, globalRelay) {
  let relay = globalRelay || null;
  if (account.relayId) {
    try {
      const selected = await getRelay(account.relayId);
      if (selected && selected.enabled !== false) relay = selected;
    } catch {
      // 中继存储不可读时退回全局中继
    }
  }
  if (!relay) return null;
  if (relay.mock === true) {
    // MOCK_DEMO 演示数据不能用于真实转发（与 relays/registry.js 同一口径）
    logWarn("relay", `中继 ${relay.id || relay.url} 是演示数据，本次直连`);
    return null;
  }
  if (account.relayIp) return { ...relay, ip: account.relayIp };
  return relay;
}

/** 入站 body 的 model 字段替换为裸 id，并强制 stream。 */
export function replaceModelInBody(bodyBuffer, modelId) {
  try {
    const obj = JSON.parse(bodyBuffer.toString("utf8"));
    obj.model = modelId;
    obj.stream = true;
    // 强制让上游在流末帧带 usage。
    // OpenAI 兼容上游默认**不一定**发 usage，只有显式传 stream_options.include_usage
    // 才保证有。不带的话统计拿到的就是 null —— 这正是「同一渠道 OpenAI 协议有数据、
    // Anthropic 协议全是 —」的原因（两条路径发出的流式请求参数不同）。
    // 对不支持该字段的上游通常是无害的忽略；真被拒的话由上层重试/换号处理。
    if (obj.stream === true) {
      obj.stream_options = { ...(obj.stream_options || {}), include_usage: true };
    }
    return Buffer.from(JSON.stringify(obj), "utf8");
  } catch {
    return bodyBuffer;
  }
}

/** 把 Anthropic 格式上游的 JSON/SSE 归一成 OpenAI 形状。 */
export function normalizeAnthropicUpstream(res, fallbackModel) {
  const contentType = res.headers.get("content-type") || "";
  if (!res.ok || !contentType.includes("text/event-stream")) {
    // 非流式 JSON：复制响应体后转换；错误体原样保留。
    return res;
  }
  const translator = new AnthropicToOpenAIStream(fallbackModel);
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  const stream = res.body.pipeThrough(
    new TransformStream({
      transform(chunk, controller) {
        const text = decoder.decode(chunk, { stream: true });
        const out = translator.push(text);
        if (out) controller.enqueue(encoder.encode(out));
      },
      flush(controller) {
        const out = translator.end();
        if (out) controller.enqueue(encoder.encode(out));
      },
    })
  );
  return new Response(stream, {
    status: res.status,
    headers: { "content-type": "text/event-stream", "cache-control": "no-store" },
  });
}

/** 非流式聚合：把 Anthropic JSON 转成 OpenAI JSON（供 aggregateSseToNonStream 的非 SSE 分支复用）。 */
export function anthropicJsonToOpenAI(json, fallbackModel) {
  if (json?.type === "message" && Array.isArray(json.content)) {
    return anthropicToOpenAIResponse(json, fallbackModel);
  }
  return json;
}

/** 聚合 OpenAI SSE 为非流式 OpenAI 兼容响应。 */
export async function aggregateSseToNonStream(upstreamResponse, fallbackModel = "") {
  const text = await upstreamResponse.text();
  const dataLines = text
    .split(/\r?\n/)
    .filter((line) => line.trim().startsWith("data:"));

  if (dataLines.length === 0) {
    try {
      return anthropicJsonToOpenAI(JSON.parse(text), fallbackModel);
    } catch {
      return { error: { message: "上游响应无法解析" } };
    }
  }

  let id = "";
  let created = 0;
  let model = "";
  let finishReason = "stop";
  let usage = null;
  let content = "";
  let reasoning = "";
  const toolMap = new Map();

  for (const line of dataLines) {
    const payload = line.trim().slice(5).trim();
    if (!payload || payload === "[DONE]") continue;
    let obj;
    try {
      obj = JSON.parse(payload);
    } catch {
      continue;
    }
    if (obj?.error) return { error: obj.error };
    if (!id && obj?.id) id = obj.id;
    if (!created && obj?.created) created = obj.created;
    if (!model && obj?.model) model = obj.model;
    if (obj?.usage && typeof obj.usage === "object") usage = obj.usage;

    const choice = obj?.choices?.[0];
    if (!choice) continue;
    const delta = choice.delta || {};
    if (typeof delta.content === "string") content += delta.content;
    if (typeof delta.reasoning_content === "string") reasoning += delta.reasoning_content;
    else if (typeof delta.reasoning === "string") reasoning += delta.reasoning;
    if (choice.finish_reason) finishReason = choice.finish_reason;

    if (Array.isArray(delta.tool_calls)) {
      for (const tc of delta.tool_calls) {
        const idx = Number.isInteger(tc?.index) ? tc.index : 0;
        if (!toolMap.has(idx)) {
          toolMap.set(idx, { id: "", type: "function", function: { name: "", arguments: "" } });
        }
        const acc = toolMap.get(idx);
        if (tc?.id) acc.id = tc.id;
        if (tc?.type) acc.type = tc.type;
        if (typeof tc?.function?.name === "string" && tc.function.name) {
          acc.function.name = tc.function.name;
        }
        if (typeof tc?.function?.arguments === "string") {
          acc.function.arguments += tc.function.arguments;
        }
      }
    }
  }

  const message = {
    role: "assistant",
    content: toolMap.size > 0 && content === "" ? null : content,
  };
  if (reasoning) message.reasoning_content = reasoning;
  if (toolMap.size > 0) {
    message.tool_calls = [...toolMap.entries()]
      .sort((a, b) => a[0] - b[0])
      .map(([, value]) => value);
  }

  return {
    id: id || "chatcmpl-gateway",
    object: "chat.completion",
    created: created || Math.floor(Date.now() / 1000),
    model: model || fallbackModel,
    choices: [{ index: 0, message, finish_reason: finishReason }],
    ...(usage ? { usage } : {}),
  };
}
