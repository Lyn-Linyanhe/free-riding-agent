/**
 * 账号凭据探针：拉一次上游模型列表，按**有没有返回内容**判断凭据是否还有效。
 *
 * 为什么需要它：
 *   账号的 `oauth.expiresAt` 是**本地估算**，不是上游给的。Loomy 写死 14 天、
 *   CatPaw 72 小时、有些渠道干脆拿不到 expires_in 就用默认值。本地估算一到点，
 *   面板就把账号标成「已过期」——但上游可能压根没作废这个 session，账号还能正常调用。
 *   反过来也有：session 被上游提前吊销，本地 expiresAt 却还显示没过期。
 *
 *   所以「能不能用」只能问上游。最便宜的通用问法是拉一次模型列表（/models）：
 *     · 返回了非空模型列表   → 凭据有效，顺带把本地 expiresAt 往后推
 *     · 返回 401 / 403      → 上游明确拒绝，凭据真失效
 *     · 超时 / 5xx / 空列表  → 无法判断，**不改状态**，保留上次结论
 *
 * 关键约束：探测结果只写 `lastProbe`，**绝不因为探测失败就判账号失效**。
 * 网络抖动、上游限流、临时 5xx 都不该让一个能用的账号从选号池里消失。
 */

import { readAccounts, writeAccounts, keyringKey, openOAuth } from "../../accounts/store.js";
import { getProvider } from "../../accounts/providers.js";
import { directFetch } from "../../net/direct-fetch.js";

/** 探测结果的有效期：10 分钟内不重复探同一个账号。 */
export const PROBE_TTL_MS = 10 * 60 * 1000;

/**
 * 只有这些渠道有可用的模型列表接口可供探测。
 * 其余渠道（如 dumate 上游 /models 全部 404）探测无意义——拉什么都失败，
 * 会得到「无法判断」而不是「失效」，等于白跑一趟还可能误导。
 */
const PROBEABLE = new Set([
  "loomy",
  "catpaw",
  "opencode-zen",
  "opencode-go",
  "opendesign",
  "mimo-plan",
  "xiaohuanxiong",
  "qoder-cn",
  "qoder-intl",
  "kuku",
  "monkeycode",
  "monkeycode-intl",
  "commandcode",
  "kimiwork",
  "kimicode",
  "zcode-zai",
  "zcode-bigmodel",
  "zcode-start-plan",
  "zcode-offpeak",
  "zcode-highspeed",
  "minimax",
  "ollama",
  "accio",
  "accio-cn",
  "officeace",
  "codearts",
  "trae",
  "stepcode-cn",
  "stepcode-intl",
]);

export function isProbeable(providerId) {
  return PROBEABLE.has(String(providerId || ""));
}

/**
 * 调对应渠道的模型列表函数。返回 { ok, models, httpStatus, authRejected }。
 *
 * 判定规则（这是需求的核心）：
 *   - 拿到了数组且长度 > 0  → ok=true
 *   - 抛出带 401/403 的错误  → ok=false 且 authRejected=true（真失效）
 *   - 其它一切（超时/5xx/空） → ok=null（无法判断，调用方据此不改状态）
 */
/**
 * 上游用「HTTP 200 + 业务码」表达凭据失效的识别。
 *
 * 线上实测（Loomy 6 个账号）：session 失效时 HTTP 仍返回 200，
 * body 是 `{"code":"100002","desc":"登录已失效，请重新登录","data":{}}`。
 * 只看 res.status 会把这类账号判成「有效」或「无法确认」——
 * 前者是对用户撒谎（明明要重登），后者会让它永远停在「待确认」。
 *
 * 这里集中识别常见的业务错误码与文案，命中即判凭据被拒。
 * 只认**明确的鉴权类**错误：配额不足、限流、模型不存在都不算凭据问题。
 */
const AUTH_ERROR_CODES = new Set([
  "100002", // Loomy：登录已失效
  "401",
  "403",
  "40100",
  "40101",
  "token_expired",
  "invalid_token",
  "session_expired",
]);
const AUTH_ERROR_TEXT_RE =
  /登录已失效|登录失效|请重新登录|未登录|会话已过期|凭证.*(?:失效|过期)|unauthor|invalid[_\s-]?(?:token|session|credential)|session[_\s-]?expired|token[_\s-]?expired/i;

function businessAuthRejection(json) {
  if (!json || typeof json !== "object") return null;
  const code = json.code ?? json.errCode ?? json.errorCode ?? json.error_code;
  const desc = String(json.desc ?? json.message ?? json.msg ?? json.error ?? "");
  const codeStr = code == null ? "" : String(code);
  if (codeStr && AUTH_ERROR_CODES.has(codeStr)) return `业务码 ${codeStr}：${desc}`.slice(0, 160);
  if (AUTH_ERROR_TEXT_RE.test(desc)) return `上游提示：${desc}`.slice(0, 160);
  return null;
}

async function callModelList(providerId, token, account) {
  const p = (name) => import(`../../gateway/${name}`);

  if (providerId === "loomy") {
    const { headersFor } = await import("../../accounts/providers.js");
    const provider = getProvider("loomy");
    const res = await directFetch("https://loomyad.xunfei.cn/api/v1/models", {
      headers: { ...headersFor(provider, token, account.meta || null), Accept: "application/json" },
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
    const json = await res.json().catch(() => null);
    if (res.status === 401 || res.status === 403) {
      return { ok: false, authRejected: true, httpStatus: res.status, models: 0 };
    }
    // HTTP 200 也可能表示失效：必须看业务码（线上实测 code=100002）
    const biz = businessAuthRejection(json);
    if (biz) {
      return { ok: false, authRejected: true, httpStatus: res.status, models: 0, error: biz };
    }
    if (!res.ok) return { ok: null, httpStatus: res.status, models: 0 };
    const list = Array.isArray(json?.data) ? json.data : Array.isArray(json?.models) ? json.models : [];
    return { ok: list.length > 0 ? true : null, httpStatus: res.status, models: list.length };
  }

  if (providerId === "catpaw") {
    const res = await directFetch("https://ai.catpaw.meituan.com/api/agent/maas/model-types", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Cookie: `X-Passport-Token=${token}`,
        "User-Agent": "CatPaw",
      },
      body: JSON.stringify({ tenant: "CatDesk", scene: "CATX_APP", env: "EXTERNAL" }),
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
    if (res.status === 401 || res.status === 403) {
      return { ok: false, authRejected: true, httpStatus: res.status, models: 0 };
    }
    if (!res.ok) return { ok: null, httpStatus: res.status, models: 0 };
    const json = await res.json().catch(() => null);
    const raw = json?.data ?? json?.model_types ?? json?.models ?? [];
    const n = Array.isArray(raw) ? raw.length : typeof raw === "object" && raw ? Object.keys(raw).length : 0;
    return { ok: n > 0 ? true : null, httpStatus: res.status, models: n };
  }
  if (providerId === "opencode-zen" || providerId === "opencode-go") {
    const base = providerId === "opencode-zen"
      ? "https://opencode.ai/zen/v1/models"
      : "https://opencode.ai/zen/go/v1/models";
    const res = await directFetch(base, {
      headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
    if (res.status === 401 || res.status === 403) {
      return { ok: false, authRejected: true, httpStatus: res.status, models: 0 };
    }
    if (!res.ok) return { ok: null, httpStatus: res.status, models: 0 };
    const json = await res.json().catch(() => null);
    const list = Array.isArray(json?.data) ? json.data : Array.isArray(json?.models) ? json.models : [];
    return { ok: list.length > 0 ? true : null, httpStatus: res.status, models: list.length };
  }
  if (providerId === "opendesign") {
    const { opendesignModels } = await p("opendesign.js");
    const list = await opendesignModels(token);
    return { ok: Array.isArray(list) && list.length > 0 ? true : null, httpStatus: 200, models: list?.length || 0 };
  }
  if (providerId === "mimo-plan") {
    const { mimoPlanModels } = await p("mimo-plan.js");
    const list = await mimoPlanModels(token);
    return { ok: Array.isArray(list) && list.length > 0 ? true : null, httpStatus: 200, models: list?.length || 0 };
  }
  if (providerId === "ollama") {
    const { ollamaModels } = await p("ollama.js");
    const list = await ollamaModels(token);
    const n = Array.isArray(list) ? list.length : 0;
    // Ollama 本地可能真的一个模型都没拉，空列表不代表凭据失效
    return { ok: n > 0 ? true : null, httpStatus: 200, models: n };
  }
  if (providerId === "kimiwork") {
    const { kimiworkModels } = await p("kimiwork.js");
    const list = await kimiworkModels(token, account.meta || {});
    return { ok: Array.isArray(list) && list.length > 0 ? true : null, httpStatus: 200, models: list?.length || 0 };
  }
  if (providerId === "kimicode") {
    const { kimiCodingModels } = await p("kimi-coding.js");
    const list = await kimiCodingModels(token, account.meta || {});
    return { ok: Array.isArray(list) && list.length > 0 ? true : null, httpStatus: 200, models: list?.length || 0 };
  }
  if (providerId === "minimax") {
    const { minimaxModels } = await p("minimax-models.js");
    const list = await minimaxModels(token);
    return { ok: Array.isArray(list) && list.length > 0 ? true : null, httpStatus: 200, models: list?.length || 0 };
  }
  if (providerId.startsWith("zcode-")) {
    const { zcodeModels } = await p("zcode-models.js");
    const list = await zcodeModels(providerId, token);
    return { ok: Array.isArray(list) && list.length > 0 ? true : null, httpStatus: 200, models: list?.length || 0 };
  }
  if (providerId === "kuku") {
    const { kukuModels } = await p("kuku.js");
    // accountId：模型目录同样会触发 STOKEN 自愈，自愈结果要写回账号（N4）
    const list = await kukuModels(token, { accountId: account?.id || "" });
    return { ok: Array.isArray(list) && list.length > 0 ? true : null, httpStatus: 200, models: list?.length || 0 };
  }
  if (providerId.startsWith("monkeycode")) {
    const { monkeycodeModels } = await p("monkeycode.js");
    const list = await monkeycodeModels(providerId, token, account.meta || {});
    return { ok: Array.isArray(list) && list.length > 0 ? true : null, httpStatus: 200, models: list?.length || 0 };
  }
  if (providerId === "commandcode") {
    const { commandcodeModels } = await p("commandcode.js");
    const list = await commandcodeModels(token);
    return { ok: Array.isArray(list) && list.length > 0 ? true : null, httpStatus: 200, models: list?.length || 0 };
  }
  if (providerId.startsWith("qoder-")) {
    const { qoderModels } = await p("qoder.js");
    const list = await qoderModels(providerId, token, account);
    return { ok: Array.isArray(list) && list.length > 0 ? true : null, httpStatus: 200, models: list?.length || 0 };
  }
  if (providerId === "officeace") {
    const { officeAceModels } = await p("officeace.js");
    const list = await officeAceModels(token, account.meta || {});
    return { ok: Array.isArray(list) && list.length > 0 ? true : null, httpStatus: 200, models: list?.length || 0 };
  }
  if (providerId === "xiaohuanxiong") {
    // 探活也走真实桌面身份：旧头拿到的是另一份目录，判「有效」的依据会失真。
    const { xiaohuanxiongDesktopHeaders } = await p("xiaohuanxiong.js");
    const res = await directFetch("https://xiaohuanxiong.com/api/web/llm/v2/model_catalog", {
      headers: xiaohuanxiongDesktopHeaders(token),
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
    if (res.status === 401 || res.status === 403) {
      return { ok: false, authRejected: true, httpStatus: res.status, models: 0 };
    }
    if (!res.ok) return { ok: null, httpStatus: res.status, models: 0 };
    const json = await res.json().catch(() => null);
    const list = json?.data?.models || json?.models || [];
    return { ok: Array.isArray(list) && list.length > 0 ? true : null, httpStatus: res.status, models: list.length };
  }
  if (providerId === "trae") {
    const { TRAE, traeHeaders } = await p("trae.js");
    let lastStatus = null;
    for (const host of TRAE.agentHosts) {
      const res = await directFetch(`${host}/api/ide/v1/get_detail_param`, {
        method: "POST",
        headers: traeHeaders(token, account.meta || {}, { stream: false }),
        body: JSON.stringify({ function: TRAE.function, config_names: null }),
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      lastStatus = res.status;
      if (res.status === 401 || res.status === 403) {
        return { ok: false, authRejected: true, httpStatus: res.status, models: 0 };
      }
      if (!res.ok) continue;
      const json = await res.json().catch(() => null);
      const list = Array.isArray(json?.data?.configs) ? json.data.configs : Array.isArray(json?.configs) ? json.configs : [];
      if (list.length > 0) return { ok: true, httpStatus: res.status, models: list.length };
    }
    return { ok: null, httpStatus: lastStatus, models: 0 };
  }
  if (providerId === "codearts") {
    const { codeartsCatalog } = await p("codearts.js");
    const list = await codeartsCatalog(account);
    const n = Array.isArray(list) ? list.length : Array.isArray(list?.models) ? list.models.length : 0;
    return { ok: n > 0 ? true : null, httpStatus: 200, models: n };
  }
  if (providerId === "accio" || providerId === "accio-cn") {
    const { accioModels } = await p("accio.js");
    const list = await accioModels(token, providerId);
    return { ok: Array.isArray(list) && list.length > 0 ? true : null, httpStatus: 200, models: list?.length || 0 };
  }
  if (providerId === "stepcode-cn" || providerId === "stepcode-intl") {
    const { stepcodeModels } = await p("stepcode.js");
    const list = await stepcodeModels({ token, account, providerId, signal: AbortSignal.timeout(PROBE_TIMEOUT_MS) });
    return { ok: Array.isArray(list) && list.length > 0 ? true : null, httpStatus: 200, models: list?.length || 0 };
  }
  return { ok: null, httpStatus: null, models: 0, unsupported: true };
}

/** 从错误里认出「上游明确拒绝」。只有这一类才允许改判失效。 */
function isAuthRejection(err) {
  const msg = String(err?.message || "");
  if (/\b(401|403)\b/.test(msg)) return true;
  if (/unauthor|forbidden|invalid[_\s-]?(token|session|credential)|session[_\s-]?expired/i.test(msg)) return true;
  return err?.authRejected === true;
}

/**
 * 探测单个账号。返回值会写进 `account.lastProbe`。
 *
 * @returns {Promise<{ok:boolean|null, authRejected?:boolean, httpStatus?:number|null, models?:number, at:string, error?:string}>}
 */
export async function probeAccount(account) {
  const at = new Date().toISOString();
  if (!isProbeable(account.provider)) {
    return { ok: null, at, unsupported: true };
  }
  const oauth = openOAuth(keyringKey(), account.oauth);
  if (!oauth.accessToken) {
    // 没有凭据本身就说明用不了，但这属于「未登录」而不是「过期」
    return { ok: null, at, error: "无凭据" };
  }
  try {
    const r = await callModelList(account.provider, oauth.accessToken, account);
    return { ...r, at };
  } catch (err) {
    if (isAuthRejection(err)) {
      return { ok: false, authRejected: true, at, httpStatus: 401, error: String(err.message || err).slice(0, 160) };
    }
    // 网络错误 / 超时 / 5xx / 解析失败：无法判断。不要据此改状态。
    return { ok: null, at, error: String(err?.message || err).slice(0, 160) };
  }
}

/**
 * 批量探测并落盘。只写 `lastProbe`，不动 `status` / `oauth.expiresAt`。
 *
 * 四个约束来自实测：
 *   1. **并发**：669 个账号串行探一次要 5 分钟以上，按钮形同虚设。按 8 路并发。
 *   2. **单账号超时要短**：ollama 实测每个请求 1.5 秒起步，15 秒超时会让一批卡住。
 *      缩到 6 秒 —— 拿不到模型列表就归入「无法确认」，比让用户干等有价值。
 *   3. **只探有疑问的**：`onlyUncertain` 默认 true，只探「本地估算已过期但还没
 *      上游结论」的账号。能用的号没必要每点一次都重探。
 *   4. **同步返回上限**：`syncLimit` 控制这次请求最多等多少个；其余丢进后台队列
 *      继续跑。按钮要的是「马上有反馈」，不是「等全部跑完」。
 */
const PROBE_CONCURRENCY = 8;
const PROBE_TIMEOUT_MS = 6000;
/**
 * 同步返回的账号数 = 一整个并发批。
 *
 * 取 8 而不是 24：24 要跑 3 批，实测响应 32 秒 —— 用户点下去半分钟没反应，
 * 会以为按钮坏了（实测过，确实以为坏了）。8 个正好一批，最坏 1 个超时周期
 * 6 秒就返回，用户立刻看到「探测了 8 个 / 其余排队中」。剩下的交给后台。
 */
const DEFAULT_SYNC_LIMIT = 8;

/** 后台续跑队列：一次只跑一个，避免用户连点导致多个批次叠加打上游。 */
let backgroundRunning = false;
let backgroundQueue = [];

async function runBackground() {
  if (backgroundRunning) return;
  backgroundRunning = true;
  try {
    while (backgroundQueue.length > 0) {
      const batch = backgroundQueue.splice(0, PROBE_CONCURRENCY);
      const accounts = await readAccounts();
      const byId = new Map(accounts.map((a) => [a.id, a]));
      await Promise.all(
        batch.map(async (id) => {
          const account = byId.get(id);
          if (!account) return;
          const probe = await probeAccount(account);
          account.lastProbe = probe;
        })
      );
      await writeAccounts(accounts);
    }
  } finally {
    backgroundRunning = false;
  }
}

export async function probeAccounts({
  providerId = null,
  force = false,
  limit = null,
  onlyUncertain = true,
  syncLimit = DEFAULT_SYNC_LIMIT,
} = {}) {
  const accounts = await readAccounts();
  const now = Date.now();
  const targets = accounts.filter((a) => {
    if (a.enabled === false) return false;
    if (providerId && a.provider !== providerId) return false;
    if (!isProbeable(a.provider)) return false;

    const last = a.lastProbe?.at ? Date.parse(a.lastProbe.at) : 0;
    const fresh = last && now - last < PROBE_TTL_MS;
    if (fresh && !force) return false; // 10 分钟内有结论，不重复探

    if (onlyUncertain) {
      // 只探真正有疑问的：本地估算已到期（可能被误判失效），或上次探测没结论。
      const expiresAt = a.oauth?.expiresAt ? Date.parse(a.oauth.expiresAt) : null;
      const locallyExpired = Number.isFinite(expiresAt) && expiresAt <= now;
      const inconclusive = a.lastProbe && a.lastProbe.ok == null;
      if (!locallyExpired && !inconclusive) return false;
    }
    return true;
  });
  const limited = limit ? targets.slice(0, limit) : targets;

  // 同步批次：只等前 syncLimit 个，让按钮立刻有反馈
  const syncBatch = limited.slice(0, syncLimit);
  const restBatch = limited.slice(syncLimit);

  const results = [];
  for (let i = 0; i < syncBatch.length; i += PROBE_CONCURRENCY) {
    const batch = syncBatch.slice(i, i + PROBE_CONCURRENCY);
    const settled = await Promise.all(
      batch.map(async (account) => ({ account, probe: await probeAccount(account) }))
    );
    for (const { account, probe } of settled) {
      account.lastProbe = probe;
      results.push({ id: account.id, provider: account.provider, ...probe });
    }
  }
  if (results.length > 0) await writeAccounts(accounts);

  // 其余丢后台，不阻塞响应
  if (restBatch.length > 0) {
    backgroundQueue.push(...restBatch.map((a) => a.id));
    runBackground().catch(() => {});
  }

  return {
    probed: results.length,
    queued: restBatch.length,
    skipped: accounts.length - results.length - restBatch.length,
    results,
  };
}
