import { createHash, randomBytes, randomUUID } from "node:crypto";
import { directFetch } from "../net/direct-fetch.js";
import { getProvider, headersFor } from "./providers.js";
import { extractTaskPoints } from "../util/reward.js";

/**
 * CodeBuddy 账号任务：
 * - CN 每日签到、补偿/礼包领取（www.codebuddy.cn）
 * - International 每日活跃会话（www.codebuddy.ai）
 * 全部直连上游，不经中继；不打印 token。
 */

const CN_CHECKIN_URL = "https://www.codebuddy.cn/v2/billing/meter/daily-checkin";
const CN_STATUS_URL = "https://www.codebuddy.cn/v2/billing/meter/checkin-activity-status";
const CN_COMP_STATUS_URL = "https://www.codebuddy.cn/billing/meter/compensation-status";
const CN_COMP_CLAIM_URL = "https://www.codebuddy.cn/billing/meter/claim-compensation";
const CN_GIFT_STATUS_URL = "https://www.codebuddy.cn/billing/meter/check-gift-claimed";
const CN_GIFT_CLAIM_URL = "https://www.codebuddy.cn/billing/meter/claim-gift";
const INTL_CHAT_URL = "https://www.codebuddy.ai/v2/chat/completions";

function decodeJwt(token) {
  try {
    const part = String(token).split(".")[1];
    const b64 = part.replace(/-/g, "+").replace(/_/g, "/");
    const pad = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    return JSON.parse(Buffer.from(pad, "base64").toString("utf8"));
  } catch {
    return null;
  }
}

function cnHeaders(token) {
  const claims = decodeJwt(token) || {};
  return {
    Authorization: `Bearer ${token}`,
    "X-User-Id": String(claims.sub || ""),
    "Content-Type": "application/json",
    Accept: "application/json",
  };
}

async function postJson(url, headers, body = {}) {
  const res = await directFetch(url, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(25_000),
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { status: res.status, json, text };
}

function isAlready(message) {
  return typeof message === "string" && /已签到|签到过|重复签到|already|repeat/i.test(message);
}

/**
 * 上游业务码是否表示成功（对齐客户端口径：0 / 200，兼容字符串）。
 */
function isApiCodeOk(code) {
  return code === 0 || code === 200 || code === "0" || code === "200";
}

/**
 * 企业版账号：上游不支持签到与个人成长任务。
 * 返回 true 时调用方应报「跳过」而不是「失败」——否则企业账号每天报错。
 *
 * ── 为什么不能只凭 403 判定（2026-11-04）─────────────────────────
 * 403 的成因有很多：凭据失效、IP 风控、账号被封、企业版限制。
 * 只看状态码就判「企业版」会把前三种静默吞成「跳过」，
 * 用户以为账号正常、实际已经登不上了 —— 比报错更难发现。
 * 因此要求**响应体里确实有企业版措辞**，单纯 403 一律按失败处理。
 */
function isEnterpriseDenial(status, payload) {
  const text = `${payload?.msg || ""} ${payload?.message || ""} ${payload?.error || ""}`.toLowerCase();
  // 企业版措辞：中英文都要认。只在有明确措辞时才判「跳过」。
  if (/enterprise|企业版|企业帐号|企业账号|organization\s+account/.test(text)) return true;
  // 上游「不支持该功能」的通用措辞，且状态码是 403/400 —— 多半也是企业版限制
  if ((status === 403 || status === 400) && /not\s+support|不支持|仅.{0,6}个人|个人版/.test(text)) return true;
  return false;
}

/**
 * CN 每日签到。
 *
 * ── 判定口径（2026-11-04 重写）────────────────────────────────
 * 旧实现只看 HTTP 2xx 就返回「签到成功 +X 积分」，其中 X 来自响应里
 * 任意位置的数字 —— 空 200、业务失败、没给 credit 都会被当成成功，
 * 面板显示成功但积分没到账，且无从察觉。
 *
 * 新口径对齐官方客户端行为（参考 workbuddy-daily 的实测结论）：
 *   1. 先查活动状态：`active === false` → 活动未开启（不是失败）；
 *      `today_checked_in === true` → 今日已签；
 *   2. 企业版账号 → 跳过（上游本就不支持）；
 *   3. POST 签到后，必须 `code` 合法 **且** `data.credit` 存在才算成功；
 *   4. `code === 10001`（今天已签）时**回读状态确认**，不盲信业务码。
 *
 * 唯一放宽：`data.credit` 缺失但 `code` 合法且回读显示已签 —— 判「已签」
 * 而不是「失败」，因为积分可能是异步到账的。
 */
export async function checkinCn(token) {
  // ── 1. 活动状态 ───────────────────────────────────────────────
  let statusData = null;
  try {
    const statusRes = await postJson(CN_STATUS_URL, cnHeaders(token));
    if (isEnterpriseDenial(statusRes.status, statusRes.json)) {
      return { status: "skipped", message: "企业版账号：上游不支持签到与个人成长任务" };
    }
    if (statusRes.status >= 200 && statusRes.status < 300 && isApiCodeOk(statusRes.json?.code)) {
      statusData = statusRes.json?.data || {};
    }
  } catch {
    // 状态查询失败不阻断：直接尝试签到，由签到结果判定
  }

  if (statusData) {
    if (statusData.active === false) {
      const name = String(statusData.activity_name || "").trim();
      return { status: "inactive", message: `签到活动未开启${name ? `（${name}）` : ""}` };
    }
    if (statusData.today_checked_in === true) {
      return {
        status: "already",
        message: `今日已签到${statusData.streak_days ? `（连签 ${statusData.streak_days} 天）` : ""}`,
      };
    }
  }

  // ── 2. 签到 ───────────────────────────────────────────────────
  let res;
  try {
    res = await postJson(CN_CHECKIN_URL, cnHeaders(token));
  } catch (err) {
    return { status: "failed", message: err.message || "签到请求失败" };
  }

  if (isEnterpriseDenial(res.status, res.json)) {
    return { status: "skipped", message: "企业版账号：上游不支持签到与个人成长任务" };
  }

  const payload = res.json || {};
  const code = payload.code;
  const data = payload.data || {};
  const message = String(payload.msg || "").trim();

  if (!(res.status >= 200 && res.status < 300)) {
    if (res.status === 400 && (code === 10001 || isAlready(message))) {
      // 10001 = 今天已签；回读确认，不盲信业务码
      const fresh = await readCheckinStatus(token);
      if (fresh?.today_checked_in === true) {
        return {
          status: "already",
          message: `今日已签到${fresh.streak_days ? `（连签 ${fresh.streak_days} 天）` : ""}`,
        };
      }
      return { status: "already", message: message || "今日已签到" };
    }
    return { status: "failed", message: message || `HTTP ${res.status}` };
  }

  // HTTP 2xx 之后仍要看业务码与 credit
  if (isApiCodeOk(code) && data.credit != null) {
    const credit = Number(data.credit) || 0;
    const fresh = await readCheckinStatus(token);
    const streak = fresh?.streak_days;
    return {
      status: "checked-in",
      message: `签到成功 +${credit} 积分${streak ? `（连签 ${streak} 天）` : ""}`,
      points: credit,
    };
  }

  if (isApiCodeOk(code) && /已签|已领|already/i.test(message)) {
    return { status: "already", message: message || "今日已签到" };
  }

  // code 合法但没给 credit：可能是异步到账，回读一次再定
  if (isApiCodeOk(code)) {
    const fresh = await readCheckinStatus(token);
    if (fresh?.today_checked_in === true) {
      return {
        status: "checked-in",
        message: `签到已记录${fresh.today_credit ? `（今日 +${fresh.today_credit} 积分）` : "（积分异步到账）"}`,
        ...(fresh.today_credit ? { points: Number(fresh.today_credit) } : {}),
      };
    }
    return { status: "unconfirmed", message: `签到未确认：${message || "响应缺少 credit 字段"}` };
  }

  return { status: "failed", message: message || `签到失败（code ${code}）` };
}

/**
 * 只读签到状态（供签到判定回读）。
 * 失败返回 null，调用方按「无法确认」处理。
 */
async function readCheckinStatus(token) {
  try {
    const res = await postJson(CN_STATUS_URL, cnHeaders(token));
    if (!(res.status >= 200 && res.status < 300)) return null;
    if (!isApiCodeOk(res.json?.code)) return null;
    return res.json?.data || null;
  } catch {
    return null;
  }
}

/** CN 补偿/礼包领取。 */
export async function claimCompensationCn(token) {
  try {
    const statusRes = await postJson(CN_COMP_STATUS_URL, cnHeaders(token));
    if (statusRes.status !== 200) {
      return { status: "failed", message: statusRes.json?.msg || `HTTP ${statusRes.status}` };
    }
    const comp = statusRes.json?.data || {};
    let gift = {};
    try {
      const giftRes = await postJson(CN_GIFT_STATUS_URL, cnHeaders(token));
      gift = giftRes.json?.data || {};
    } catch {
      gift = {};
    }
    const claimed = [];
    let failed = null;
    if (comp.active === true && !comp.claimed) {
      const res = await postJson(CN_COMP_CLAIM_URL, cnHeaders(token));
      if (res.status === 200 && (res.json?.code === 0 || res.json?.code === "0")) {
        claimed.push({ type: "compensation", amount: Number(comp.credit_num) || 0 });
      } else {
        failed = res.json?.msg || `HTTP ${res.status}`;
      }
    }
    if (gift.active === true && !gift.claimed) {
      const res = await postJson(CN_GIFT_CLAIM_URL, cnHeaders(token));
      if (res.status === 200 && (res.json?.code === 0 || res.json?.code === "0")) {
        claimed.push({ type: "gift", amount: Number(gift.credit_num) || 0 });
      } else {
        failed = failed || res.json?.msg || `HTTP ${res.status}`;
      }
    }
    if (claimed.length > 0) {
      return {
        status: "claimed",
        amount: claimed.reduce((sum, item) => sum + item.amount, 0),
        detail: claimed,
      };
    }
    if (failed) return { status: "failed", message: failed };
    if (comp.claimed === true || gift.claimed === true) return { status: "already", message: "已领取" };
    if (comp.active === false && (!gift || gift.active === false)) {
      return { status: "no-activity", message: "暂无活动" };
    }
    return { status: "already", message: "已领取" };
  } catch (err) {
    return { status: "failed", message: err.message || "领取请求失败" };
  }
}

/** MiniMax 每日签到。 */
export async function minimaxSignin(token) {
  const headers = { Authorization: `Bearer ${token}`, Accept: "application/json" };
  const qs = "?timezone_offset=28800&is_desktop=1&client=desktop";
  const base = "https://agent.minimax.cn/minimax-cloud/api/v1/signin";
  try {
    const statusRes = await directFetch(`${base}/status${qs}`, {
      headers,
      signal: AbortSignal.timeout(25_000),
    });
    const statusJson = await statusRes.json().catch(() => null);
    if (statusRes.status === 401 || Number(statusJson?.base_resp?.status_code) === 1004) {
      return { status: "credential_invalid", message: "MiniMax 登录态已失效（HTTP 401）" };
    }
    const data = statusJson?.data || statusJson || {};
    const today = Array.isArray(data.days) ? data.days.find((day) => day?.is_today) : null;
    const todayPoints = Number(today?.points) || null;
    if (
      data.signed === true ||
      data.signedToday === true ||
      data.isSigned === true ||
      data.todaySigned === true ||
      Number(today?.status) === 3
    ) {
      return {
        status: "already",
        message: todayPoints != null ? `今日已签到 +${todayPoints} 积分` : "今日已签到",
        ...(todayPoints != null ? { points: todayPoints } : {}),
      };
    }
    const claimRes = await directFetch(`${base}/claim${qs}`, {
      method: "POST",
      headers,
      body: "{}",
      signal: AbortSignal.timeout(25_000),
    });
    const claimJson = await claimRes.json().catch(() => null);
    if (claimRes.status === 401 || Number(claimJson?.base_resp?.status_code) === 1004) {
      return { status: "credential_invalid", message: "MiniMax 登录态已失效（HTTP 401）" };
    }
    const claimCore = claimJson?.data && typeof claimJson.data === "object" ? claimJson.data : claimJson;
    const claimResult = Number(claimCore?.claim_result);
    const points = extractTaskPoints(claimJson) ?? todayPoints;
    if (claimResult === 2) {
      return {
        status: "already",
        message: points != null ? `今日已签到 +${points} 积分` : "今日已签到",
        ...(points != null ? { points } : {}),
      };
    }
    if (claimRes.ok) {
      const baseMessage = claimJson?.msg || claimJson?.message || "签到成功";
      return {
        status: "checked-in",
        message: points != null && !/积分/.test(baseMessage) ? `${baseMessage} +${points} 积分` : baseMessage,
        ...(points != null ? { points } : {}),
      };
    }
    if (/已签到|already|repeat/i.test(claimJson?.msg || claimJson?.message || "")) {
      return { status: "already", message: "今日已签到" };
    }
    return { status: "failed", message: claimJson?.msg || `HTTP ${claimRes.status}` };
  } catch (err) {
    return { status: "failed", message: err.message || "MiniMax 签到失败" };
  }
}

/** 小浣熊每日积分领取。meta.deviceId 让已绑定的号沿用上游下发的那份指纹。 */
export async function xiaohuanxiongCheckinTask(token, meta = {}) {
  const { xiaohuanxiongCheckin } = await import("../gateway/xiaohuanxiong.js");
  return xiaohuanxiongCheckin(token, { deviceId: meta.deviceId || "" });
}

/** 小浣熊桌面端登录奖励：用收入明细核验永久积分是否真正到账。 */
export async function xiaohuanxiongDesktopRewardTask(token, meta = {}) {
  const { xiaohuanxiongDesktopReward } = await import("../gateway/xiaohuanxiong.js");
  return xiaohuanxiongDesktopReward(token, { deviceId: meta.deviceId || "" });
}

/**
 * Loomy 每日积分刷新（等价于「签到」）。
 *
 * 上游**没有独立的签到接口**：客户端全包里检索「签到 / checkin / 每日任务」零命中。
 * 它每天把「每日赠送积分」刷回 5000 的机制是
 * `POST {integration}/api/v1/points/first-login`，客户端每次登录成功后都会调。
 * 把同一个调用接进定时任务，长期不登录的账号也能每天把赠送积分续上。
 *
 * 判据：HTTP 通且业务码 `000000` 才算成功；重复调用按天幂等（返回成功）。
 */
export async function loomyCheckinTask(token, meta = {}) {
  const { loomyFirstLogin } = await import("./login-flows.js");
  const { loomySigningKey } = await import("./loomy-signing.js");
  const key = await loomySigningKey(meta);
  if (!key) {
    return {
      status: "failed",
      message: "Loomy 请求签名常量未配置（由部署环境 LOOMY_AK_ID / LOOMY_AK_SECRET 提供）",
    };
  }
  const result = await loomyFirstLogin(token, key.akId, key.akSecret);
  if (!result.ok) return { status: "failed", message: result.message || "Loomy 每日积分刷新失败" };
  return { status: "checked-in", message: "每日赠送积分已刷新" };
}

/** OfficeAce 每日领奖励积分。 */
export async function officeAceCheckinTask(token, meta = {}) {
  const { officeAceCheckin } = await import("../gateway/officeace.js");
  return officeAceCheckin(token, meta);
}

/**
 * OfficeAce 个人体验版开通（首次登录赠送）。
 *
 * 客户端首次登录会走 `ensureTrialActivated`：先查订阅，未开通就
 * POST /v1/subscription/period 下单 SKU `officeace.personal.package.trial`。
 * 这里把同一套动作接进定时任务，新导入的账号第一次跑任务就会自动领到。
 * 幂等：已开通直接返回 already，不会重复下单。
 */
export async function officeAceTrialTask(token, meta = {}) {
  try {
    const { officeAceEnsureTrial } = await import("../gateway/officeace-signer.js");
    const { parseOfficeAceCredential } = await import("../gateway/officeace.js");
    const cred = parseOfficeAceCredential(token);
    const merged = { ...cred, ...meta };
    if (!merged?.accessKeyId && !merged?.ak) {
      return { status: "failed", message: "缺少控制面临时凭据（AK/SK），无法开通体验版" };
    }
    const r = await officeAceEnsureTrial(merged);
    return {
      status: r.status === "granted" ? "checked-in" : "already",
      message: r.message,
      detail: r.detail,
    };
  } catch (err) {
    return { status: "failed", message: err.message || "OfficeAce 体验版开通失败" };
  }
}

/** Trae 每日签到。 */
export async function traeCheckinTask(token, meta) {
  const { traeCheckin } = await import("../gateway/trae.js");
  return traeCheckin(token, meta);
}

const ZCODE_BILLING = "https://zcode.z.ai/api/v1/zcode-plan";
/** zcode 平面（登录 / 领取 / 激活事件）。 */
const ZCODE_ORIGIN = "https://zcode.z.ai";

/**
 * 设备标识 `X-Device-Mid`。
 *
 * 上游要求它**必须是 UUID 形态**且**跨请求稳定**：缺它、或值不是 UUID 形态，
 * 网关一律回 `400 {"code":3001,"msg":"parameter error"}`（连匿名探测也一样）。
 * 而现编一个值每次都不一样，风控看到的是「同一个账号天天换设备」——所以必须
 * 从账号 meta 里持久化读取，没有才生成一次并落盘。
 *
 * 旧实现用 `sha256(token).slice(0,32)`：既不是 UUID 形态（恒 3001），
 * 又随 token 轮换而变。改用 `crypto.randomUUID()`（标准 UUID v4 形态）。
 */
export function zcodeDeviceMid(meta = {}) {
  const existing = String(meta.deviceMid || "").trim();
  // UUID v4 形态校验：8-4-4-4-12 十六进制
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(existing)) {
    return existing;
  }
  return randomUUID();
}

function zcodeBillingHeaders(token, meta = {}) {
  const mid = zcodeDeviceMid(meta);
  return {
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
    // 版本/渠道须与推理端一致：ZCode 桌面端把 `X-Release-Channel` 作为套餐平面
    // 的灰度开关（bundle `DF(e)` 返回值），`production` 与 `stable` 走同一套
    // billing 路由，但 UA 版本差太多会被旧版兼容分支接走，返回的 plans 形状不同。
    "User-Agent": "ZCode/3.16.2",
    "HTTP-Referer": "https://zcode.z.ai",
    "X-Title": "Z Code@cli",
    "X-ZCode-App-Version": "3.16.2",
    "X-Platform": "darwin-arm64",
    "X-Release-Channel": "production",
    "X-Client-Language": "unknown",
    "X-Client-Timezone": "unknown",
    "X-Os-Category": "macos",
    "X-Device-Mid": mid,
  };
}

/**
 * 查询当前套餐状态与续期窗口。
 *
 * `GET /api/v1/zcode-plan/billing/current` 是 ZCode 桌面端判定「这个账号
 * 现在该用哪个 provider 端点」的依据（bundle `zcodePlanBillingCurrentUrl`）。
 * 它的关键字段是套餐是否仍在有效期内以及下一次可领取/续期的时间点：
 *   · 有效期内 → 面板显示 available，走 plan 端点
 *   · 过期/未开通 → coding_plan_not_entitled，只能走免费 Start Plan
 * 拿它做续签判据，比"每天盲试 claim"准确：活动没开时不会误报失败。
 *
 * @returns {Promise<{ok:boolean,status:number,data:object|null,message?:string}>}
 */
export async function zcodeBillingStatus(token, meta = {}) {
  if (String(token).split(".").length !== 3) {
    return { ok: false, status: 0, data: null, message: "仅 Coding Plan JWT 支持套餐查询（API Key 账号跳过）" };
  }
  try {
    const res = await directFetch(`${ZCODE_BILLING}/billing/current`, {
      headers: zcodeBillingHeaders(token, meta),
      signal: AbortSignal.timeout(15000),
    });
    const body = await res.json().catch(() => null);
    const code = Number(body?.code);
    if (res.status === 404) {
      return { ok: false, status: 404, data: null, message: "套餐接口未上线" };
    }
    if (!res.ok || (Number.isFinite(code) && code !== 0)) {
      return {
        ok: false,
        status: res.status,
        data: null,
        message: body?.msg || body?.message || `HTTP ${res.status}`,
      };
    }
    return { ok: true, status: res.status, data: body?.data ?? null };
  } catch (err) {
    return { ok: false, status: 0, data: null, message: err?.message || "套餐查询失败" };
  }
}

/**
 * 上报一条激活事件。
 *
 * 领取资格的前置条件：账号得先被上游认成「今天活跃过」。官方客户端启动时打
 * `app_launch` 与 `app_daily_active` 两条事件；不走客户端时症状是「明明有资格，
 * 探测却空 / 领取被判 1004」。
 *
 * 两个要点：
 *   · **不带任何鉴权头**——身份全在 body 里（server 按 user_id + device_mid 关联）。
 *   · 每条事件的 `event_id` 必须是**新 UUID**（上游按它去重，复用=报了等于没报）。
 */
async function reportZcodeActivation(eventName, token, meta = {}) {
  const deviceMid = zcodeDeviceMid(meta);
  const payload = {
    event_id: randomUUID(),
    client_timezone: "Asia/Shanghai",
    client_language: "zh-CN",
    element_name: eventName,
    event_region: "app",
    event_type: "view",
    user_id: String(meta.userId || meta.uid || ""),
    screen_resolution: "2560x1440",
    app_version: "3.14.0",
    device_os_category: "macos",
    device_os_version: "14.5",
    device_mid: deviceMid,
    mac_id: "",
    marketing_params: "{}",
  };
  try {
    const res = await directFetch(`${ZCODE_ORIGIN}/api/v1/event/report`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(25_000),
    });
    return res.ok;
  } catch {
    // 上报失败不阻断领取：上游可能只是没记活跃，claim 本身仍可能成功
    return false;
  }
}

/**
 * ZCode 套餐/周末活动领取：先上报激活事件（资格前置）→ preview → claim。
 *
 * biz code 语义（照上游全表）：
 *   1001 不存在 / 1002 不可领（活动未开始）/ 1003 已领 / 1004 不符资格
 *   1005 当日额度尽 / 3001 参数错误（最常见成因缺 X-Device-Mid）/ 3007 验证码失败
 *   404 = 活动未上线（正常轮询节奏，不能退避）
 */
export async function zcodeClaimTask(token, meta = {}) {
  if (String(token).split(".").length !== 3) {
    return { status: "skipped", message: "仅 Coding Plan JWT 支持套餐领取（API Key 账号跳过）" };
  }
  try {
    // 资格前置：先让上游把账号认成「今天活跃」
    const launched = await reportZcodeActivation("app_launch", token, meta);
    const active = await reportZcodeActivation("app_daily_active", token, meta);

    // 续签判据：先读套餐现状。有效期内的账号不必走 claim —— claim 是「领新套餐」，
    // 对已在期的账号会回 1003/1002，留着当续签信号反而掩盖真实状态。
    // 这一步只读，失败不阻断（旧账号可能没有 billing/current 权限）。
    const billing = await zcodeBillingStatus(token, meta);
    if (billing.ok && billing.data) {
      const cur = billing.data;
      // 兼容上游两种形状：{ plan } 或 { subscription } / { current }
      const activePlan = cur.plan || cur.subscription || cur.current || null;
      const expireAt = activePlan?.expire_at || activePlan?.expireAt || cur.expire_at || null;
      const expireMs = expireAt ? new Date(expireAt).getTime() : NaN;
      if (Number.isFinite(expireMs) && expireMs > Date.now()) {
        const leftDays = Math.max(0, Math.round((expireMs - Date.now()) / 86400000));
        return {
          status: "checked-in",
          message: `套餐在期（剩余 ${leftDays} 天，到期 ${String(expireAt).slice(0, 10)}），无需领取`,
          billing: cur,
        };
      }
    }

    const previewRes = await directFetch(
      `${ZCODE_BILLING}/billing/preview?app_version=3.16.2&platform=darwin-arm64`,
      { headers: zcodeBillingHeaders(token, meta), signal: AbortSignal.timeout(25_000) }
    );
    const preview = await previewRes.json().catch(() => null);
    const code = Number(preview?.code);
    if (previewRes.status === 404) {
      return { status: "no-activity", message: "活动尚未上线" };
    }
    if (!previewRes.ok || (Number.isFinite(code) && code !== 0)) {
      const hint = code === 1004 && !launched && !active
        ? "（已尝试上报活跃事件但失败，可在官方客户端登录一次再试）"
        : "";
      return { status: "failed", message: `${preview?.msg || preview?.message || `HTTP ${previewRes.status}`}${hint}` };
    }
    const plans = Array.isArray(preview?.data?.plans) ? preview.data.plans : [];
    if (plans.length === 0) {
      return { status: "no-activity", message: "暂无可领取的套餐/活动" };
    }
    const claimed = [];
    const needManual = [];
    const failed = [];
    // 1005「今日名额用完」单独归集：这是正常排队而非失败，
    // 且带 next_at（名额恢复时间），调用方可据此退避（见上方的分支注释）
    const quotaExhausted = [];
    for (const plan of plans) {
      const planId = String(plan?.plan_id || plan?.planId || "");
      if (!planId) continue;
      const name = String(plan?.name || planId);
      const res = await directFetch(`${ZCODE_BILLING}/billing/claim`, {
        method: "POST",
        headers: zcodeBillingHeaders(token, meta),
        body: JSON.stringify({ plan_id: planId }),
        signal: AbortSignal.timeout(25_000),
      });
      const body = await res.json().catch(() => null);
      const bizCode = Number(body?.code);
      if (res.ok && (!Number.isFinite(bizCode) || bizCode === 0)) {
        claimed.push(name);
      } else if (bizCode === 1003) {
        claimed.push(`${name}（已领取）`);
      } else if (bizCode === 1005) {
        // ── 1005 不是失败，是「今日名额用完」（2026-11-04 借鉴 zcode2api）──
        // 上游在 data.plan.ends_at 给出名额恢复时间（秒）。
        // 我们此前把它归进 failed，用户看到「领取失败」实际是正常排队。
        //
        // 注意：nextAt 目前**只用于展示**（写进任务日志文案）。
        // 参考项目用它做「等待期内跳过、不耗验证码」的退避，我们没有对应实现——
        // zcodeClaim 是按「今日已跑」调度的（task-scheduler-store 的 markTaskRun），
        // 一天只跑一次，1005 不会造成请求风暴。若将来改成周期轮次，再把 nextAt
        // 接进调度（workbuddyTravel 已有 nextAt 消费的先例可参照）。
        // 恢复时间：主路径是 data.plan.ends_at（snake_case），
        // 兜底也按同一风格写（此前写成 data.endsAt，上游若用 data.ends_at 两个键都取不到）
        const endsRaw = body?.data?.plan?.ends_at ?? body?.data?.ends_at ?? body?.data?.endsAt;
        const endsSec = Number(endsRaw);
        const nextAt = Number.isFinite(endsSec) && endsSec > 0 ? endsSec * 1000 : null;
        quotaExhausted.push({
          name,
          nextAt,
          note: nextAt ? `名额用完，${new Date(nextAt).toISOString().slice(0, 16).replace("T", " ")} 后恢复` : "今日名额用完",
        });
      } else if (bizCode === 3007 || bizCode === 3001) {
        needManual.push(name);
      } else {
        failed.push(`${name}: ${body?.msg || body?.message || `HTTP ${res.status}`}`);
      }
    }
    if (claimed.length) {
      return {
        status: "claimed",
        message: `已领取：${claimed.join("、")}`,
        needManual,
        failed,
        ...(quotaExhausted.length ? { quotaExhausted } : {}),
      };
    }
    // 全部因名额用完：这是「正常排队」，不是失败
    if (quotaExhausted.length && !failed.length) {
      return {
        status: "quota-exhausted",
        message: `今日名额已用完：${quotaExhausted.map((q) => q.note).join("；")}`,
        quotaExhausted,
        needManual,
      };
    }
    if (needManual.length) {
      return {
        status: "need-manual",
        message: `需要人机验证码：${needManual.join("、")}`,
        needManual,
      };
    }
    return {
      status: "failed",
      message: failed[0] || "领取失败",
      failed,
      ...(quotaExhausted.length ? { quotaExhausted } : {}),
    };
  } catch (err) {
    return { status: "failed", message: err.message || "ZCode 领取失败" };
  }
}

/** TeleAgent 每日签到。 */
export async function teleagentCheckinTask(token, meta) {
  const { teleagentCheckin } = await import("../gateway/teleagent.js");
  return teleagentCheckin(token, meta);
}

/**
 * AutoClaw 每日签到。
 *
 * 除了 task-complete 签到，还要触发一次「登录活跃」：活动福利（Weekly Perks /
 * 登录奖励）没有领取接口，只有 `POST /userapi/v1/user-info` 会让服务端入账
 * （参考实现 2026-10-15 逐条实测：签到本身、refresh、home-fetch 都不触发）。
 * 触发后等 1.5 秒再读流水确认到账，把金额并进签到消息。
 */
export async function autoclawCheckinTask(providerId, token, meta = {}) {
  const { autoclawCheckin, autoclawTriggerLoginActive, autoclawPromotionReward } = await import("../gateway/autoclaw.js");
  const result = await autoclawCheckin(providerId, token);
  // 已签到时仍然触发：福利与签到是两件事，今天可能还没发
  await autoclawTriggerLoginActive(providerId, token, meta);
  await new Promise((r) => setTimeout(r, 1500));
  const promo = await autoclawPromotionReward(providerId, token);
  if (promo?.granted) {
    const base = typeof result.message === "string" ? result.message : "";
    result.message = base ? `${base}（活动福利 +${promo.points} 已到账）` : `活动福利 +${promo.points} 已到账`;
    result.points = (Number(result.points) || 0) + promo.points;
    if (result.status === "failed") result.status = "checked-in";
  }
  return result;
}

/** DuMate 每日签到。 */
export async function dumateCheckinTask(cookie) {
  const { dumateCheckin } = await import("../gateway/dumate.js");
  return dumateCheckin(cookie);
}

/**
 * 豆包工作模式每日签到。
 *
 * POST /alice/ug/campaign/landing/checkin {scene} → reward_amount 积分。
 * 上游按天幂等：`idempotent:true` 表示当天已签，gateway 内已归成 ok 而非失败；
 * `code=710010702` 表示该账号未命中签到活动，也不是错误。
 */
export async function doubaoWorkCheckinTask(cookie, meta = {}) {
  const { doubaoWorkCheckin } = await import("../gateway/doubao-work.js");
  return doubaoWorkCheckin(cookie, meta);
}

/** 豆包工作 每日权益自动领（任务实例登记 → 真实跑推荐 prompt → 等完成 → 领取）。 */
export async function doubaoWorkAutoTasksTask(cookie, meta = {}) {
  const { doubaoWorkAutoTasks } = await import("../gateway/doubao-work.js");
  return doubaoWorkAutoTasks(cookie, meta);
}

/** KukuAI 每日签到（freepoint 每日任务领取：LOGIN / CHAT，接口幂等）。 */
export async function kukuCheckinTask(token, { accountId = "" } = {}) {
  const { kukuCheckin } = await import("../gateway/kuku.js");
  // accountId：签到前的 STOKEN 自愈结果要写回账号（否则重启后每次签到都重换）
  return kukuCheckin(token, { accountId });
}

/**
 * CodeArts 每日福利领取。
 *
 * 这不是「签到」，形状差得很远：本家是**运营活动交付**（delivery → claim →
 * confirm → 回读确认，三个接口、两套状态、一个幂等键）。自动只领「每日登录送
 * 积分」一类（USER_LOGIN + CREDIT）——注册礼 / 学生礼 / 邀请礼是一次性奖励，
 * 自动领等于替用户做决定。领取到账的是**套餐赠送积分**，不增加福利模型的
 * token 池。顺带把 benefit 档案自愈一次（幂等，官方客户端每次启动都调）。
 */
export async function codeartsCheckinTask(token, meta = {}) {
  const { codeartsCheckin, readCredential } = await import("../gateway/codearts.js");
  // token 参数在编排层是解密后的 accessToken（对 CodeArts 是凭据载荷 JSON）；
  // 适配器的 readCredential 吃账号记录形态，这里按它的读取规则就地构造。
  const account = { oauth: { accessToken: token }, meta };
  const credential = readCredential(account);
  if (!credential) {
    return { status: "failed", message: "CodeArts 凭据缺失（accessToken 载荷不是合法的凭据块），请重新登录" };
  }
  return codeartsCheckin(account, credential);
}

/** Qoder 每日签到 + 活动领取。 */
export async function qoderTasks(token, meta = {}) {
  const { qoderCheckin, qoderClaimCampaigns } = await import("../gateway/qoder.js");
  const realm = meta.realm === "intl" ? "intl" : "cn";
  const uid = meta.uid || "";
  const daily = await qoderCheckin(token, realm, uid);
  const campaigns = await qoderClaimCampaigns(token, realm, uid);
  return {
    ...daily,
    campaigns,
    message: [daily.message, campaigns.message].filter(Boolean).join("；"),
  };
}

function codebuddyConversationHeaders(seed) {
  const conversationId = createHash("sha256").update(String(seed || "codebuddy")).digest("hex").slice(0, 32);
  const requestId = randomBytes(16).toString("hex");
  return {
    "X-Conversation-ID": conversationId,
    "X-Conversation-Request-ID": requestId,
    "X-Conversation-Message-ID": requestId,
    "X-Request-ID": requestId,
    "X-Agent-Intent": "craft",
    "X-Agent-Type": "main",
  };
}

export async function probeIntl(token, meta = {}) {
  const provider = getProvider("codebuddy-intl");
  const uid = meta.uid || meta.userId;
  // 第一发：桌面端链路的最小对话（沿用既有已验证路径，不动）
  let desktopOk = false;
  try {
    const res = await directFetch(INTL_CHAT_URL, {
      method: "POST",
      headers: {
        ...headersFor(provider, token),
        ...codebuddyConversationHeaders(token),
        "Content-Type": "application/json",
        Accept: "text/event-stream",
      },
      body: JSON.stringify({
        model: "hy4-preview",
        stream: true,
        max_tokens: 16,
        messages: [
          { role: "system", content: "You are a helpful assistant." },
          { role: "user", content: "hi" },
        ],
      }),
      signal: AbortSignal.timeout(30_000),
    });
    if (res.ok) {
      await res.text().catch(() => {});
      desktopOk = true;
    } else {
      const text = await res.text().catch(() => "");
      return { status: "failed", message: text.slice(0, 200) || `HTTP ${res.status}` };
    }
  } catch (err) {
    return { status: "failed", message: err.message || "活跃请求失败" };
  }

  // 第二发：网页通道的 agent 会话。
  // 参考实现的抓包结论：**点亮每日活跃计数的是这一发**（带 prompt 建会话即计），
  // 桌面端 chat/completions 成功也不计。网页链路只认 Authorization: Bearer 与
  // X-User-Id 两个凭据头，UA 是浏览器的——同一份凭据直接可用，无需网页登录。
  // 失败不影响结论（桌面端那发已经成功）。
  const web = await probeIntlWebConversation(token, uid);
  if (web.ok) {
    return { status: "session-ok", message: "活跃会话完成（含网页通道）" };
  }
  return {
    status: desktopOk ? "session-ok" : "failed",
    message: desktopOk ? `活跃会话完成（网页通道未确认：${web.message}）` : web.message,
  };
}

/** 网页通道建会话（`POST {web}/console/as/conversations/`）。 */
async function probeIntlWebConversation(token, uid) {
  const url = "https://www.codebuddy.ai/console/as/conversations/";
  try {
    const res = await directFetch(url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        authorization: `Bearer ${token}`,
        ...(uid ? { "x-user-id": String(uid) } : {}),
        origin: "https://www.codebuddy.ai",
        referer: "https://www.codebuddy.ai/app",
        "user-agent":
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36",
      },
      body: JSON.stringify({
        prompt: "Hi",
        model: "hy4-preview",
        conversationOrigin: "workbuddy-app",
        plugins: [{ name: "weixinpay", marketplace: "codebuddy-builtin" }],
      }),
      signal: AbortSignal.timeout(30_000),
    });
    if (res.ok) {
      await res.text().catch(() => {});
      return { ok: true };
    }
    const text = await res.text().catch(() => "");
    return { ok: false, message: text.slice(0, 160) || `HTTP ${res.status}` };
  } catch (err) {
    return { ok: false, message: err.message || "网页通道请求失败" };
  }
}
