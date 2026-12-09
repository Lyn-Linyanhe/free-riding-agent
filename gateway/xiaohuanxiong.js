import { createServer } from "node:http";
import { randomBytes, createHash } from "node:crypto";
import { directFetch, fetchWithHeadersTimeout } from "../net/direct-fetch.js";
import { extractTaskPoints } from "../util/reward.js";

/**
 * 商汤小浣熊（xiaohuanxiong.com）上游。
 * - 聊天：OpenAI 兼容端点，上游支持流式；统一强制 stream=true，非流式由网关聚合。
 * - token：access/refresh JWT；refresh 走 /api/web/auth/v1/refresh。
 * - 签到：GET /api/web/office/v3/setting_info 触发每日积分发放。
 * - 余额：GET /api/web/points/v1/balance。
 */

const ORIGIN = "https://xiaohuanxiong.com";
const CHAT_URL = `${ORIGIN}/api/web/llm/v2/chat/completions`;
const REFRESH_URL = `${ORIGIN}/api/web/auth/v1/refresh`;
const SETTING_URL = `${ORIGIN}/api/web/office/v3/setting_info`;
const BALANCE_URL = `${ORIGIN}/api/web/points/v1/balance`;
const BILLS_URL = `${ORIGIN}/api/web/points/v1/bills`;
const BILLS_V2_URL = `${ORIGIN}/api/web/points/v2/bills`;
//: 每日积分**领取**：2026-12 起上游改成两段式（prepare 拿 claim_token → claim 确认）。
//: setting_info 的 `daily_point_claim.status` 是权威状态源（claimable / claimed）。
//: 旧实现只读 setting_info 的 point_grant_popups，于是永远报「已签到」却从没领过。
const DAILY_CLAIM_PREPARE_URL = `${ORIGIN}/api/web/points/v2/daily-claim/prepare`;
const DAILY_CLAIM_URL = `${ORIGIN}/api/web/points/v2/daily-claim`;
//: captcha_param 空串会被判 400 100000（请求体非法，连验证码校验都到不了）；
//: 任意非空串才能拿到真正的判定结果（1000201/1000202 = 验证码不通过）。
const CLAIM_CAPTCHA_PLACEHOLDER = "x";
const CLAIM_CAPTCHA_CODES = new Set([1000201, 1000202]);
const CLAIM_ALREADY_CODE = 1000204;
// 可信设备绑定与保活。上游只有这两个端点能「认下」一台设备；
// 不发绑定就等于每次都以「陌生设备」出现（见 bindDevice 的说明）。
const DEVICE_BIND_URL = `${ORIGIN}/api/web/auth/v1/devices_current_bind`;
const DEVICE_HEARTBEAT_URL = `${ORIGIN}/api/web/auth/v1/devices_current_heartbeat`;

/**
 * 桌面端身份头 + UA。
 *
 * ── 为什么 UA 才是关键（2026-11 逆向 D:\@raccoonoffice-desktop）──────
 * 客户端 (`out/_next/.../35005-*.js` 里的 `runtimeAdapter`) 这样取客户端信息：
 *
 *     platform = UA.match(/Raccoon-Platform=([^?]+)/)
 *     version  = UA.match(/Raccoon-Version=([^?]+)/)
 *     deviceId = UA.match(/Raccoon-Device-ID=([^?\s]+)/)
 *
 * 然后 `createHeaders()` 把它们发成 `X-Client-Platform` / `X-Client-Version` /
 * `X-Client-Device-ID`。**但服务端下发「桌面端登录奖励」看的是 UA 本身**
 * （`point_grant_popups` 由 `GET setting_info` 按 UA 判定后带回），
 * 只发自定义头、UA 还是普通 fetch 的，服务端就当网页端 —— 所以以前
 * 怎么核验都领不到。
 *
 * 这里两者都给：UA 内嵌参数（服务端判定用）+ 自定义头（接口兼容用）。
 */
const DESKTOP_UA_BASE =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) " +
  "raccoon-work/1.1.5 Chrome/128.0.0.0 Electron/32.0.0 Safari/537.36";

/**
 * 稳定的设备指纹：**按账号**派生，不按 token。
 *
 * ── 为什么不能用 token 派生（2026-12-09 修正）─────────────────────
 * 旧实现是 `sha256("raccoon-desktop:" + token)`。小浣熊的 access token 每次
 * refresh 都换一枚，于是同一个账号的 device id 跟着 token 一起漂：
 *
 *     第 1 次 token → d0a87582ebf88d977f84033e73df7ed9
 *     第 2 次 token → 5c3b46a992ad5311b00587d868801ea5
 *     第 3 次 token → 43d586584dffe7607015c6a26a9cb06a
 *
 * 上游看到的是「同一枚凭据不断声明新设备」，正是风控最敏感的形态
 * （本项目 11 月两次封号，第一次就是设备/指纹关联）。注释写着「避免被当成
 * 新设备」，实现上却每轮续期漂一次。
 *
 * 现在改用 JWT 的 `sub`（形如 `pu-01a1e...`，账号级、永不变化）派生：
 * token 轮换不影响，重启不影响，多副本也不影响。
 *
 * 上游若已为这个账号下发过 device_id（`account.meta.deviceId`），优先用那份 ——
 * 重新派生等于换设备，会把已绑定的号打成「新设备」。派生只在没有既有值时兜底。
 *
 * 派生形态照 AgentHub 号池的既有算法（`sha256("agenthub:raccoon:" + uid)`
 * → 8-4-4-4-12，第 13 位固定 4、第 17 位固定 a），这样从别的号池导入时指纹不漂移。
 */
const DEVICE_ID_PREFIX = "agenthub:raccoon:";

function accountUidOf(token) {
  const payload = jwtPayloadObject(token);
  const sub = payload?.sub;
  return typeof sub === "string" ? sub.trim() : "";
}

function deriveDeviceIdFromUid(uid) {
  const seed = createHash("sha256")
    .update(DEVICE_ID_PREFIX + (uid || "anon"))
    .digest("hex");
  return `${seed.slice(0, 8)}-${seed.slice(8, 12)}-4${seed.slice(13, 16)}-a${seed.slice(17, 20)}-${seed.slice(20, 32)}`;
}

/**
 * 设备 id 的唯一出口。
 *
 * 优先级：显式传入（账号已绑定的 deviceId）> JWT sub 派生 > token 派生兜底。
 * 最后那档只在 token 不是合法 JWT 时才会走到（例如粘贴的是整段 cookie），
 * 此时没有更好的账号级标识可用。
 */
function desktopDeviceId(token, explicitDeviceId = "") {
  const explicit = String(explicitDeviceId || "").trim();
  if (explicit) return explicit;
  const uid = accountUidOf(token);
  if (uid) return deriveDeviceIdFromUid(uid);
  return createHash("sha256").update(`raccoon-desktop:${String(token || "")}`).digest("hex").slice(0, 32);
}

function desktopUserAgent(token, explicitDeviceId = "") {
  const deviceId = desktopDeviceId(token, explicitDeviceId);
  return `${DESKTOP_UA_BASE} Raccoon-Platform=desktop-windows Raccoon-Version=1.1.5 Raccoon-Device-ID=${deviceId}`;
}

/**
 * 桌面端请求头。
 *
 * `deviceId` 从调用方传下来（账号 meta 里的既有值）；不传则按账号派生。
 * 两者都拿不到时退回 token 派生 —— 见 `desktopDeviceId` 的说明。
 */
function desktopHeaders(token, deviceId = "") {
  const resolved = desktopDeviceId(token, deviceId);
  return {
    Authorization: `Bearer ${token}`,
    Accept: "application/json",
    // 服务端判定「桌面端」看的是 UA 内嵌参数（见上）
    "User-Agent": desktopUserAgent(token, resolved),
    // 官方 1.1.5 桌面端 package.clientName + requestHeaders.js。
    "X-Client-Name": "raccoon-work",
    "X-Client-Platform": "desktop-windows",
    "X-Client-Version": "1.1.5",
    "X-Client-Page": "background",
    "X-Client-Device-ID": resolved,
    "X-Raccoon-Language": "zh",
  };
}

/**
 * 供「目录刷新 / 账号探活」这类旁路调用复用的桌面头。
 *
 * ── 为什么必须复用（2026-12-09 实测）─────────────────────────────
 * model-refresh-service 与 account-probe 各自手写了一套头，且仍在用旧伪造身份
 * （`User-Agent: xhx2api/0.1.0`、`X-Client-Version: v1.0.0`）。上游按 UA 分目录：
 * 旧 UA 拉到的是 `sn-deepseek-v4-1-flash`，而真实可用的是
 * `sn-deepseek-v4-1-flash-1017` —— 目录里列出的名字发出去会被静默回落到默认
 * 模型并照常扣积分（本次实测就是这样烧了 1 分）。
 *
 * 所以旁路调用必须和真实对话用同一套身份。这里只暴露头，不暴露派生细节。
 */
export function xiaohuanxiongDesktopHeaders(token, { deviceId = "" } = {}) {
  return desktopHeaders(token, deviceId);
}

/** 设备绑定请求体。字段名与取值照官方客户端（desktop-windows / Windows 10 19045）。 */
const DEVICE_PLATFORM = "desktop-windows";
const DEVICE_OS = "windows";
const DEVICE_OS_VERSION = "10.0.19045";

/**
 * 把当前设备绑定为这个账号的可信设备，返回上游认下的 device_id。
 *
 * ── 为什么必须显式调用、不能自动跑（2026-12-09）─────────────────
 * Coding2API 的技术文档记了一条硬约束：**重复 bind 会被判
 * `device_session_mismatch` 并永久锁死**，只有 `session_needs_bind` 为真时才该绑。
 * 所以这里不做「每次请求前顺手绑一下」，只给账号导入 / 人工修复提供一个入口，
 * 由调用方自己决定时机；已绑定的号（meta.deviceId 有值）不该再进来。
 *
 * 上游对「已经绑过」的返回不是 2xx：它用 200 状态码包一个业务码
 * （实测是 `100002`）。那不是失败 —— 语义上「这个会话已经有设备」正是我们要的，
 * 当成错误会让批量补绑把健康号报成失败、本地状态也补不上。
 *
 * ── 返回值里 deviceId 是**客户端** id，不是上游的（2026-12-09 修正）──────
 * 上游回的是它自己分配的 `device_id`（实测形态 `dev<uuid>-<uuid>`），
 * 而 `client_device_id` 是我们发过去的那份（uid 派生，UUIDv4 形态）。
 * 要持久化的是**客户端** id：后续请求的 `X-Client-Device-ID` 与 UA 内嵌
 * `Raccoon-Device-ID` 都要复用它。把服务端 id 回填进 meta.deviceId 会让
 * 下一次请求拿「服务端设备号」冒充「客户端设备号」，身份直接错位。
 * 上游那份放 `upstreamDeviceId` 仅供排查。
 *
 * @returns {{ ok: boolean, deviceId?: string, upstreamDeviceId?: string,
 *             alreadyBound?: boolean, message?: string }}
 */
export async function bindDevice(token, { deviceId = "" } = {}) {
  const resolved = desktopDeviceId(token, deviceId);
  const body = {
    client_device_id: resolved,
    client_device_id_source: "unknown",
    client_platform: DEVICE_PLATFORM,
    client_version: "1.1.5",
    device_name: `DESKTOP-${resolved.replace(/-/g, "").slice(0, 7).toUpperCase()}`,
    os: DEVICE_OS,
    os_version: DEVICE_OS_VERSION,
    application: "desktop",
    push_permission: "unknown",
  };
  try {
    const { res, body: resp, text } = await requestJson(DEVICE_BIND_URL, {
      method: "POST",
      headers: { ...desktopHeaders(token, resolved), "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      return { ok: false, message: resp?.message || `设备绑定 HTTP ${res.status}` };
    }
    const code = responseCode(resp);
    const boundId = String(resp?.data?.device_id || resp?.data?.client_device_id || "").trim();
    if (code === 100002 || /already|已绑|exist/i.test(String(resp?.message || ""))) {
      return { ok: true, deviceId: resolved, upstreamDeviceId: boundId || null,
               alreadyBound: true, message: "该会话已有设备（幂等成功）" };
    }
    if (code != null && code !== 0) {
      return { ok: false, message: resp?.message || `设备绑定 code=${code}` };
    }
    if (!boundId) {
      return { ok: false, message: `上游没有返回 device_id: ${String(text).slice(0, 120)}` };
    }
    return { ok: true, deviceId: resolved, upstreamDeviceId: boundId };
  } catch (err) {
    return { ok: false, message: err.message || "设备绑定失败" };
  }
}

/**
 * 设备保活心跳。
 *
 * 绑完不心跳，上游可能把设备判成离线。失败静默：保活是辅助能力，
 * 它挂了不该影响聊天与签到。
 */
export async function deviceHeartbeat(token, { deviceId = "" } = {}) {
  try {
    const { res } = await requestJson(DEVICE_HEARTBEAT_URL, {
      method: "POST",
      headers: { ...desktopHeaders(token, deviceId), "Content-Type": "application/json" },
      body: JSON.stringify({ client_device_id: desktopDeviceId(token, deviceId) }),
    });
    return res.ok;
  } catch {
    return false;
  }
}

async function requestJson(url, init = {}) {
  const effectiveInit = init.signal ? init : { ...init, signal: AbortSignal.timeout(20_000) };
  const res = await directFetch(url, effectiveInit);
  const text = await res.text();
  let body = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = null;
  }
  return { res, body, text };
}

/** 聊天：原样转发 OpenAI 请求，强制流式。 */
export async function callXiaohuanxiongChat({ token, bodyBuffer, modelId, deviceId = "" }) {
  let body;
  try {
    body = JSON.parse(bodyBuffer.toString("utf8"));
  } catch {
    throw new Error("请求体不是合法 JSON");
  }
  body.model = modelId;
  body.stream = true;
  const res = await fetchWithHeadersTimeout(CHAT_URL, {
    method: "POST",
    headers: {
      ...desktopHeaders(token, deviceId),
      "Content-Type": "application/json",
      Accept: "text/event-stream",
    },
    body: JSON.stringify(body),
  });

  if (!res.ok || !res.body) return res;

  // 首帧比对回显的 model，拦下「静默回落」（见 detectModelFallback）。
  const probe = await detectModelFallback(res, modelId);
  if (probe.mismatch) {
    try { await probe.reader.cancel(); } catch {}
    return modelFallbackResponse(probe.mismatch.requested, probe.mismatch.echoed);
  }
  // 校验通过：把已经读掉的字节拼回去，交给下游当正常流用。
  return rebuildStream(res, probe);
}

/**
 * 读上游流的第一段，取出回显的 model 与已消费的字节。
 *
 * ── 为什么不用 res.clone()（2026-12-09 实测）──────────────────────
 * WHATWG 流的 `tee()` 语义要求**两支都被消费或取消**才收尾。用 clone 读副本、
 * 然后只 cancel 副本那一支，会一直挂在 `reader.cancel()` 上不返回 —— 本次实现
 * 第一版就踩了这个坑，本地 mock 直接 unsettled top-level await。所以改成读
 * **原流**，把读到的字节与剩余 reader 一起交回调用方重建 Response。
 *
 * @returns {{ mismatch: null | {requested:string, echoed:string}, head: string, reader: ReadableStreamDefaultReader }}
 */
async function detectModelFallback(res, requestedModel) {
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let head = "";
  const want = String(requestedModel || "").trim();
  if (!want) return { mismatch: null, head, reader };

  try {
    // 首帧通常就在第一个 chunk 里。上限 8 次读取，避免异常上游把整个回答缓冲下来。
    for (let reads = 0; reads < 8; reads += 1) {
      const { value, done } = await reader.read();
      if (done) break;
      head += decoder.decode(value, { stream: true });
      const echoed = echoedModelFromSse(head);
      if (echoed) {
        return {
          mismatch: echoed === want ? null : { requested: want, echoed },
          head,
          reader,
        };
      }
      // 见到收尾标记还没等到 model → 上游没回显，不判失败
      if (head.includes("[DONE]") || head.includes('"usage"')) break;
    }
  } catch {
    // 读失败不该阻断主流程：宁可放过一次回落，也不能把正常请求判死。
  }
  return { mismatch: null, head, reader };
}

/** 从 SSE 文本里取第一处 `"model":"..."`。 */
function echoedModelFromSse(text) {
  const m = /"model"\s*:\s*"([^"]+)"/.exec(text);
  return m ? m[1] : "";
}

/**
 * 把「已读的 head + 剩余 reader」拼成一个新的 Response。
 *
 * 头与状态码原样沿用，只替换 body。head 为空时直接把剩余流交回去，不做无谓包装。
 */
function rebuildStream(res, probe) {
  const { head, reader } = probe;
  if (!head) {
    return new Response(readerStream(reader, null), {
      status: res.status,
      statusText: res.statusText,
      headers: res.headers,
    });
  }
  return new Response(readerStream(reader, head), {
    status: res.status,
    statusText: res.statusText,
    headers: res.headers,
  });
}

/** 先吐 head（已解码的文本），再续上剩余字节流。 */
function readerStream(reader, headText) {
  const encoder = new TextEncoder();
  return new ReadableStream({
    async start(controller) {
      try {
        if (headText) controller.enqueue(encoder.encode(headText));
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          controller.enqueue(value);
        }
        controller.close();
      } catch (err) {
        controller.error(err);
      }
    },
    cancel(reason) {
      return reader.cancel(reason).catch(() => {});
    },
  });
}

/**
 * 模型回落的错误响应。
 *
 * 用 502 而不是 400：错的不是调用方的请求体（模型名在目录里），是上游没按
 * 约定执行。编排层对 5xx 会换号重试 —— 换号也救不了同一个错误模型名，
 * 但这里换号是安全的（本请求一个字节都还没下发）。错误码给客户端可读的原因，
 * 而不是让它以为调用成功。
 */
function modelFallbackResponse(requested, echoed) {
  return new Response(
    JSON.stringify({
      error: {
        code: "upstream_model_fallback",
        message:
          `上游把模型 ${requested} 静默回落成了 ${echoed}（该模型名可能不存在或已下线）。` +
          `本次请求已中止，未按原模型计费口径交付结果；请核对模型目录后重试。`,
        requested_model: requested,
        echoed_model: echoed,
      },
    }),
    { status: 502, headers: { "Content-Type": "application/json" } }
  );
}

/**
 * 小浣熊 access token 的寿命（秒）。
 *
 * ── 为什么必须读 JWT exp（2026-11 线上实锤）────────────────────────
 * 上游刷新响应里**没有可用的 `expires_in`**（实测缺字段 / 不是秒数），旧实现
 * 恒落 3600 兜底，于是每轮维护（10 分钟）都命中小浣熊，并把 refresh token
 * 轮换一次；库里的 `oauth.expiresAt` 只剩 0.8 小时，而 token 实际寿命是
 * 720 小时（`exp − iat`，还剩 81.9 / 13.3 小时）。参考实现
 * （raccoon/refresh.rs::expiry）同样只用 access token 的 JWT `exp`，
 * 完全不用 `expires_in`。
 *
 * 余量取 60 秒，与 AutoClaw 的 `autoclawTokenLifetimeSeconds` 同一口径
 * （那边也是 `exp − now − 60`，并把下限钳到 60 秒）。与那边有一处差异（审查 P2-3）：
 * `util/token.js::jwtExpSeconds` 只认**整数** exp，而参考实现的 `expiry()`
 * （raccoon/refresh.rs:95）对 `exp` 是 `as_f64().or_else(as_str().parse::<f64>())`
 * —— 数字与**字符串数字**都认。本函数照参考放宽到字符串形态（见 `jwtExpLoose`），
 * 不改 util 的公共语义（那边被维护任务/额度判据共用，收紧的口径有它自己的理由）。
 * 两种形态都解不出才回落到 `expires_in` / 3600。
 */
export function xiaohuanxiongTokenLifetimeSeconds(accessToken, { now = Date.now(), fallbackSeconds = null } = {}) {
  const jwtExp = jwtExpLoose(accessToken);
  if (jwtExp) return Math.max(60, jwtExp - Math.floor(now / 1000) - 60);
  return fallbackSeconds;
}

/**
 * JWT payload 里的 `exp`（秒）；数字与字符串数字都认，解不出返回 0。
 *
 * 口径照参考 `raccoon/refresh.rs::expiry`：`exp` 是 number → 取 f64；是 string →
 * `parse::<f64>()`；其它（缺失 / NaN / Infinity / 非数字串 / <= 0）一律解不出。
 * 允许小数与指数形态（参考同样按 f64 处理），但返回值必须是有限正数并取整——
 * 返回的是「秒」，下游按 `exp − now − 60` 算出寿命。
 */
function jwtExpLoose(token) {
  const payload = jwtPayloadObject(token);
  if (!payload) return 0;
  const raw = payload.exp;
  const value = typeof raw === "number"
    ? raw
    : typeof raw === "string" ? Number(raw.trim()) : NaN;
  return Number.isFinite(value) && value > 0 ? Math.floor(value) : 0;
}

/**
 * 三段式 JWT 的 payload 对象（不验签）。不是 JWT / payload 不是对象 → null。
 *
 * 参考实现用 `claims()`（payload 是 JSON 对象）判定「上游回的是不是一枚 token」；
 * `util/token.js::jwtExpSeconds` 更严（还要求整数 exp），不能拿来当这个判据 ——
 * 否则 exp 是字符串形态的合法 token 会被误判成「上游没给 token」。寿命计算
 * 由上面的 `jwtExpLoose` 单独读 exp（数字/字符串都认，照参考 expiry()）。
 */
function jwtPayloadObject(token) {
  const parts = String(token || "").split(".");
  if (parts.length !== 3) return null;
  try {
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const pad = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    const payload = JSON.parse(Buffer.from(pad, "base64").toString("utf8"));
    return payload && typeof payload === "object" && !Array.isArray(payload) ? payload : null;
  } catch {
    return null;
  }
}

/** 响应 `code`：数字或字符串数字两种形态都认（参考 raccoon/refresh.rs::code 同款）。 */
function responseCode(body) {
  const raw = body?.code;
  if (typeof raw === "number") return Number.isInteger(raw) ? raw : null;
  if (typeof raw === "string") {
    const text = raw.trim();
    return /^[+-]?\d+$/.test(text) ? Number(text) : null;
  }
  return null;
}

/**
 * 刷新：POST /api/web/auth/v1/refresh。
 *
 * 协议逐字对齐参考实现（raccoon/refresh.rs::request / run）：
 *   · 头：`Authorization: Bearer <当前 access token>`、`User-Agent: raccoon-work`、
 *     `X-Client-Name: raccoon-work`、`Content-Type/Accept: application/json`；
 *   · 体：`{refresh_token}`；
 *   · 响应 `code` 可能是数字或字符串（`code()` 两种都认）；
 *   · HTTP 非 2xx 或 `code != 0` 判失败，其中 **HTTP 401 或
 *     `code ∈ {200033,200034,200035}`** 是「需重新登录」（参考把它映射成 401）；
 *   · 成功要求 `data.access_token` 是三段式 JWT；`data.refresh_token` 缺失时沿用旧的。
 *
 * 与参考的一处差异：没有当前 access token 时不发 `Authorization` 头（参考的调用
 * 上下文里 access token 恒存在，硬发一个 `Bearer `（空）只是谎报身份；本仓还有
 * 401 强刷等入口可能只拿到 refresh_token）。其余头照参考带。
 *
 * 失败分类（供维护任务使用）：
 *   · 401 / 200033-200035 → 抛 `credential_invalid`（进 6 小时退避，面板提示重登）；
 *   · 网络错误 / 5xx / 其它 code → 返回 null（瞬时失败，下一轮重试）。
 */
export async function refreshXiaohuanxiong(refreshTokenValue, meta = {}) {
  if (!refreshTokenValue) return null;
  const previousAccess = String(meta?.accessToken || "").trim();
  const headers = {
    "Content-Type": "application/json",
    Accept: "application/json",
    // 参考实现写死这两样（user_agent 的默认值就是 "raccoon-work"）
    "User-Agent": "raccoon-work",
    "X-Client-Name": "raccoon-work",
  };
  if (previousAccess) headers.Authorization = `Bearer ${previousAccess}`;
  let res;
  let body;
  try {
    ({ res, body } = await requestJson(REFRESH_URL, {
      method: "POST",
      headers,
      body: JSON.stringify({ refresh_token: refreshTokenValue }),
    }));
  } catch {
    // 网络错误 / 超时：瞬时失败，保留旧 token，下一轮重试
    return null;
  }
  // code 数字或字符串两种形态（参考 raccoon/refresh.rs::code 逐字）
  const code = responseCode(body);
  const relogin = res.status === 401
    || code === 200033 || code === 200034 || code === 200035;
  if (relogin) {
    const err = new Error(`小浣熊 refresh_token 已失效（HTTP ${res.status}，code ${String(body?.code ?? "-")}），需重新登录`);
    err.code = "credential_invalid";
    throw err;
  }
  // 参考：非 2xx 或 code != 0（含 code 缺失但 HTTP 非 2xx）都判失败
  if (!res.ok || (Number.isFinite(code) && code !== 0)) return null;
  const data = body?.data && typeof body.data === "object" ? body.data : (body || {});
  const accessToken = String(data.access_token || "").trim();
  // 成功响应必须给一枚 JWT（参考用 claims(token) 判 payload 是对象；不是就判失败）
  if (!accessToken || !jwtPayloadObject(accessToken)) return null;
  const nextRefresh = String(data.refresh_token || "").trim() || refreshTokenValue;
  const expiresIn = xiaohuanxiongTokenLifetimeSeconds(accessToken, {
    fallbackSeconds: Number(data.expires_in) > 0 ? Number(data.expires_in) : 3600,
  });
  return {
    accessToken,
    refreshToken: nextRefresh,
    expiresIn,
    // 「这次续期有没有把 token 换新」要留证：维护任务的节流对「没被延长」的
    // 情况按 60 分钟间隔（见 account-maintenance.js::shouldThrottleXiaohuanxiongRefresh）。
    // 只有手里有旧 token 才判得出来；没有就不断言。
    ...(previousAccess ? { metaPatch: { xiaohuanxiongRefreshUnchanged: accessToken === previousAccess } } : {}),
  };
}

function todayString() {
  return new Date().toISOString().slice(0, 10);
}

async function hasTodayPositiveBill(token, deviceId = "") {
  try {
    const { res, body } = await requestJson(`${BILLS_URL}?paging.limit=20&paging.offset=0`, {
      headers: desktopHeaders(token, deviceId),
    });
    if (!res.ok) return false;
    const items = body?.data?.items || [];
    return items.some((item) => {
      const day = String(item?.created_at || "").slice(0, 10);
      return day === todayString() && Number(item?.points) > 0;
    });
  } catch {
    return false;
  }
}

/**
 * 每日签到 / 每日积分领取。
 *
 * ── 2026-12 上游改了签到模型（旧实现因此从未真正领过）──────────────
 * 旧实现把 `GET setting_info` 当成「触发发放」，再读 `point_grant_popups`。
 * 现行接口是一个**显式领取**流程：
 *
 *     GET  setting_info                → data.daily_point_claim.status
 *                                        claimable = 今天还能领（含 points）
 *                                        claimed   = 今天已领
 *     POST points/v2/daily-claim/prepare → {claim_token, points}
 *     POST points/v2/daily-claim         → {claim_token, captcha_param}
 *                                          → data.status == "claimed"
 *
 * `captcha_param` 是阿里云滑块凭证。空串会被判 400 100000（请求体非法），
 * 任意非空占位值才能拿到真正的判定：1000201/1000202 = 验证码不通过（只能
 * 网页端手动领），1000204 = 今日已领（并发重放）。
 *
 * 因此本函数顺序是「新流程优先、旧路径兜底」：`daily_point_claim` 存在就
 * 走领取；字段缺失（老账号/上游回退）才回落到原来的 popups + 当日账单判据。
 */
export async function xiaohuanxiongCheckin(token, { verifyBills = true, deviceId = "" } = {}) {
  try {
    const { res, body, text } = await requestJson(SETTING_URL, {
      headers: desktopHeaders(token, deviceId),
    });
    if (!res.ok) {
      return { status: "failed", message: body?.message || `HTTP ${res.status}` };
    }
    if (body?.code != null && Number(body.code) !== 0) {
      return { status: "failed", message: body?.message || `code=${body.code}` };
    }
    const data = body?.data || {};

    // ── 新流程：显式领取 ────────────────────────────────────────
    const claim = data.daily_point_claim;
    if (claim && typeof claim === "object") {
      const claimStatus = String(claim.status || "");
      if (claimStatus === "claimed") {
        return { status: "already", message: "今日已签到（上游 status=claimed）" };
      }
      if (claimStatus !== "claimable") {
        // 停用 / 未开始等其它状态：不硬领，如实说明原因。
        return {
          status: "skipped",
          message: `今日积分不可领取（status=${claimStatus || "未知"}）`,
          raw: text.slice(0, 200),
        };
      }
      return await claimDailyPoints(token, deviceId, claim);
    }

    // ── 旧路径兜底：popups / toast / 当日账单 ────────────────────
    const popups = Array.isArray(data.point_grant_popups) ? data.point_grant_popups : [];
    const toast = data.point_grant_toast;
    const granted = popups.length > 0 || (toast != null && toast !== "");
    if (verifyBills && !granted) {
      const credited = await hasTodayPositiveBill(token, deviceId);
      if (!credited) {
        return { status: "already", message: "今日未检测到新积分入账（可能已领取）" };
      }
    }
    const points = granted ? extractTaskPoints(data) : null;
    return {
      status: granted ? "checked-in" : "already",
      message: granted
        ? points != null ? `签到成功 +${points} 积分` : "签到成功"
        : "今日已签到",
      ...(points != null ? { points } : {}),
      detail: granted ? { popups: popups.length, toast } : undefined,
      raw: granted ? undefined : text.slice(0, 200),
    };
  } catch (err) {
    return { status: "failed", message: err.message || "签到请求失败" };
  }
}

/**
 * 执行一次每日积分领取（prepare → claim）。
 *
 * 拆出来是因为流程有三段、每段失败语义不同：prepare 拿不到 token 是上游
 * 协议异常（不能重试到死），claim 的验证码类业务码是「只能网页端手动领」
 * （重试无意义），1000204 是「已领」（按成功收口）。
 */
async function claimDailyPoints(token, deviceId, claim) {
  const expected = Number(claim?.points);
  const prepared = await requestJson(DAILY_CLAIM_PREPARE_URL, {
    method: "POST",
    headers: { ...desktopHeaders(token, deviceId), "Content-Type": "application/json" },
    body: "{}",
  });
  if (!prepared.res.ok) {
    return { status: "failed", message: `领取准备失败：${prepared.body?.message || `HTTP ${prepared.res.status}`}` };
  }
  const prepCode = responseCode(prepared.body);
  if (prepCode != null && prepCode !== 0) {
    if (prepCode === CLAIM_ALREADY_CODE) {
      return { status: "already", message: "今日已签到" };
    }
    return { status: "failed", message: `领取准备被拒：${prepared.body?.message || `code=${prepCode}`}` };
  }
  const claimToken = String(prepared.body?.data?.claim_token || "").trim();
  if (!claimToken) {
    return { status: "failed", message: "领取准备没有返回 claim_token" };
  }

  const claimed = await requestJson(DAILY_CLAIM_URL, {
    method: "POST",
    headers: { ...desktopHeaders(token, deviceId), "Content-Type": "application/json" },
    body: JSON.stringify({ claim_token: claimToken, captcha_param: CLAIM_CAPTCHA_PLACEHOLDER }),
  });
  const code = responseCode(claimed.body);
  if (code === CLAIM_ALREADY_CODE) {
    return { status: "already", message: "今日已签到（上游称已领取）" };
  }
  if (code != null && CLAIM_CAPTCHA_CODES.has(code)) {
    return {
      status: "failed",
      message: "领取需要人机验证，只能在小浣熊网页端手动领取",
      detail: { claim_code: code },
    };
  }
  if (!claimed.res.ok || (code != null && code !== 0)) {
    return {
      status: "failed",
      message: `领取失败：${claimed.body?.message || `HTTP ${claimed.res.status}`}${code != null ? `（code=${code}）` : ""}`,
      detail: { claim_code: code },
    };
  }
  const result = claimed.body?.data || {};
  const granted = Number(result.granted_points);
  if (String(result.status || "") !== "claimed") {
    // 上游回了 200 但状态不是 claimed：不能当成功，否则面板显示已签、实际没钱。
    return {
      status: "failed",
      message: `领取未确认（status=${result.status || "未知"}）`,
      detail: { claim_status: result.status || null },
    };
  }
  const points = Number.isFinite(granted)
    ? granted
    : (Number.isFinite(expected) ? expected : null);
  return {
    status: "checked-in",
    message: points != null ? `签到成功 +${points} 积分` : "签到成功",
    ...(points != null ? { points } : {}),
    detail: {
      granted_points: Number.isFinite(granted) ? granted : null,
      available_points: result.available_points ?? null,
      business_date: result.business_date || null,
    },
  };
}

function desktopRewardTotal(grants) {
  return (Array.isArray(grants) ? grants : [])
    .filter((grant) => /桌面端登录/.test(String(grant.eventName || "")))
    .reduce((sum, grant) => sum + (Number(grant.points) || 0), 0);
}

/**
 * 桌面端登录奖励：主动触发领取。
 *
 * ── 领取机制（逆向结论）─────────────────────────────────────
 * 客户端**没有"领取"动作**。`getUserSettingInfo()` 只是一个 GET：
 *
 *     GET /api/web/office/v3/setting_info
 *     → data.point_grant_popups = [{ source: "desktopLogin", points, ... }]
 *
 * 发不发奖励由**服务端**决定：它看请求的 UA 是不是桌面端，是且当天/首次
 * 未发过，就把 `desktopLogin` 塞进 popups 一并返回 —— 换句话说，
 * 「打开桌面端并请求 setting_info」就是领取本身。
 *
 * 所以这里不再"先查账单判断有没有"（那样第一次永远是 already），
 * 而是**每次都带桌面 UA 请求 setting_info**，让服务端去判定并发奖，
 * 再用积分明细确认到账。
 */
export async function xiaohuanxiongDesktopReward(token, { deviceId = "" } = {}) {
  try {
    const before = await fetchPointGrants(token, { deviceId }).catch(() => ({ grants: [] }));
    const previous = desktopRewardTotal(before.grants);

    // 这一步就是「打开桌面端」：桌面 UA + 桌面头请求 setting_info
    const { res, body, text } = await requestJson(SETTING_URL, { headers: desktopHeaders(token, deviceId) });
    if (!res.ok) {
      return { status: "failed", message: body?.message || `桌面端登录奖励读取失败（HTTP ${res.status}）` };
    }
    if (body?.code != null && Number(body.code) !== 0) {
      return { status: "failed", message: body?.message || `桌面端登录奖励读取失败（code=${body.code}）` };
    }

    // 服务端当次就把奖励塞进来了：直接读 popups
    const popups = Array.isArray(body?.data?.point_grant_popups) ? body.data.point_grant_popups : [];
    const desktopPopups = popups.filter((p) => /desktopLogin|桌面端登录/i.test(String(p?.source || p?.event_name || "")));
    const popupPoints = desktopPopups.reduce((sum, p) => sum + (Number(p?.points) || 0), 0);

    // 再对一次账：popups 有值但明细还没刷出来时也能确认
    const after = await fetchPointGrants(token, { deviceId }).catch(() => ({ grants: [] }));
    const total = desktopRewardTotal(after.grants);
    // ── 只能报**本次新到账**的量 ──────────────────────────────
    // 旧实现写成 `Math.max(total - previous, popupPoints)`：
    //   total 是**历史累计**的桌面端奖励（永久保留、不会减少），
    //   所以 total - previous 恒为 0，而 popupPoints 只要 popups 里有
    //   desktopLogin 就是 3000 → 每次运行都报「+3000 永久积分」。
    //   用户反馈「任务日志里每次执行都显示 3000」正是这个。
    //
    // 正确口径：本次真正新增 = after.total - before.total。
    // 这个奖励**只有一次**（服务端只在该账号首次桌面端登录时发），
    // 之后再跑必然是 0，应如实报「已领取」。
    const gained = Math.max(0, total - previous);

    if (gained > 0) {
      return {
        status: "checked-in",
        message: `桌面端登录奖励到账 +${gained} 永久积分（该奖励每个账号仅一次）`,
        points: gained,
        detail: { popups: desktopPopups.length, total },
      };
    }
    // 已经领过（历史上有过 desktopLogin 入账）—— 这是常态，不是失败
    if (previous > 0) {
      return {
        status: "already",
        message: `桌面端登录奖励已领取过（累计 ${previous} 积分，该奖励每个账号仅一次）`,
        points: 0,
      };
    }
    return {
      status: "already",
      message: "本次未触发新奖励（该账号可能已领取，或需要先在桌面端完成一次登录）",
      points: 0,
      raw: text.slice(0, 200),
    };
  } catch (err) {
    return { status: "failed", message: err.message || "桌面端登录奖励领取失败" };
  }
}

async function fetchPointGrants(token, { pageLimit = 100, maxPages = 20, deviceId = "" } = {}) {
  const grants = [];
  let cursor = "";
  let truncated = false;
  for (let page = 0; page < maxPages; page += 1) {
    const params = new URLSearchParams({ "paging.limit": String(pageLimit), type: "income" });
    if (cursor) params.set("cursor", cursor);
    const { res, body } = await requestJson(`${BILLS_V2_URL}?${params}`, { headers: desktopHeaders(token, deviceId) });
    if (!res.ok) throw new Error(body?.message || `积分明细 HTTP ${res.status}`);
    if (body?.code != null && Number(body.code) !== 0) throw new Error(body?.message || `积分明细 code=${body.code}`);
    const data = body?.data || {};
    for (const item of Array.isArray(data.items) ? data.items : []) {
      grants.push({
        points: Number(item?.points) || 0,
        grantAt: item?.grant_at || item?.created_at || null,
        expireAt: item?.expire_at || null,
        bizType: String(item?.biz_type || ""),
        eventName: String(item?.event_name || ""),
      });
    }
    cursor = String(data?.next_cursor || data?.cursor || data?.paging?.next_cursor || data?.paging?.cursor || "");
    const hasMore = data?.has_more ?? data?.paging?.has_more ?? Boolean(cursor);
    if (!hasMore || !cursor) return { grants, truncated: false };
  }
  truncated = true;
  return { grants, truncated };
}

/** 积分余额与收入明细（官方 v2 账单含每笔 grant_at/expire_at）。 */
export async function xiaohuanxiongBalance(token, { deviceId = "" } = {}) {
  try {
    const { res, body } = await requestJson(BALANCE_URL, { headers: desktopHeaders(token, deviceId) });
    if (!res.ok) throw new Error(body?.message || `HTTP ${res.status}`);
    if (body?.code != null && Number(body.code) !== 0) throw new Error(body?.message || `code=${body.code}`);
    const data = body?.data || {};
    const { grants, truncated } = await fetchPointGrants(token, { deviceId });
    const num = (v) => (v == null || v === "" ? null : Number(v));
    return {
      available: num(data.available_points),
      daily: num(data.daily_points),
      monthly: num(data.monthly_points),
      reward: num(data.reward_points),
      topup: num(data.topup_points),
      grants,
      grantsTruncated: truncated,
    };
  } catch (err) {
    return { error: err.message || "余额查询失败" };
  }
}

const XHX_LOGIN_URL = `${ORIGIN}/code/authorize`;
const XHX_EXCHANGE_URL = `${ORIGIN}/api/web/auth/v1/login_with_authorization_code`;
/**
 * 新版换码端点（2026-10-27 实测新增）：`POST /api/web/auth/v1/authorization_code`。
 *
 * 与旧端点的区别：
 *   · 授权码放在 `Authorization: Bearer <code>` 头里，不是 JSON body；
 *   · 需要先过图形验证码（body `{captcha_param}`），服务端校验 `captcha_result === true`；
 *   · 它其实是「已登录会话 → 换一个 authorization_code」的服务端内部接口，
 *     不是给第三方应用用的。
 *
 * 因此**不作为主路径**：我们的场景是「用户在自己浏览器授权 → 把 code 粘回来」，
 * 旧端点仍在线（实测无效 code 返回 200035 authorization_code_not_found_error，
 * 是业务错误而非 404），继续用它。这里保留常量与探测结果，便于上游彻底切换时排查。
 */
const XHX_EXCHANGE_URL_V2 = `${ORIGIN}/api/web/auth/v1/authorization_code`;

/**
 * desktop 模式固定回调：授权页把 code 拼在这个 scheme 上，用户复制整条链接粘回。
 *
 * 2026-10-27 复核：授权页前端 bundle 里这段逻辑仍在
 *   `new URL(desktop && !desktopCallback ? "office-raccoon://auth/callback" : redirect)`
 * 但**只有当 `desktop_callback` 参数缺省时**才走 scheme；且新校验 `k(redirect, state)`
 * 要求 redirect 精确匹配 `http://127.0.0.1:<1024-65535>/auth/callback`
 * 且 state 必须是 **64 位十六进制**。命令行拿 32 位 hex 会被静默判非法。
 */
const XHX_DESKTOP_CALLBACK = "office-raccoon://auth/callback";

/**
 * 授权页接受的 state 长度：64 位十六进制。
 *
 * 旧实现用 `randomBytes(16).toString("hex")`（32 位），新前端校验
 * `/^[a-f0-9]{64}$/` 不通过 → state 被丢弃 → 用户登录后回到授权页时
 * 上下文丢失，表现为「授权完回来还是让重新授权」。
 */
function newXhxState() {
  return randomBytes(32).toString("hex");
}

/**
 * 两种登录模式，取决于网关能不能收到浏览器的回调：
 *
 * - `idea`（自动回调）：授权页用 fetch 把 code 送到 `redirect` 指定的本机地址。
 *   仅当浏览器与网关**同机**时可用——因为授权页硬校验 `redirect` 必须是
 *   loopback（见下），服务器部署时浏览器的 127.0.0.1 指向用户自己的电脑，
 *   回调永远到不了网关。
 * - `desktop`（手动粘贴）：不传 redirect，授权页把 code 拼到
 *   `office-raccoon://auth/callback` 上；用户复制地址栏整条链接粘回管理台。
 *   与浏览器/网关是否同机无关，服务器部署只能走这条。
 *
 * 授权页对 redirect 的校验（前端 bundle 里的 k 函数）只放行 loopback：
 *   仅 http + hostname ∈ {127.0.0.1, localhost, [::1]} 且带端口才算合法，
 *   公网 IP 与域名一律被静默丢弃（实测 SSR 里 redirect 直接变空）。
 * 因此「把回调指向服务器公网地址」这条路在小浣熊侧不成立。
 *
 * 参考实现 xiaohuanxiong2api 同样只走 desktop + 手动粘贴（internal/server/login.go）。
 */
const pendingXhx = new Map();
let callbackServer = null;
let callbackPort = 0;
let callbackStarting = null;

const ALLOWED_CALLBACK_ORIGINS = new Set([
  "https://xiaohuanxiong.com",
  "https://www.xiaohuanxiong.com",
]);

function handleCallback(req, res) {
  const origin = String(req.headers.origin || "");
  if (ALLOWED_CALLBACK_ORIGINS.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
  }
  res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
  if (req.method === "OPTIONS") {
    res.writeHead(204);
    res.end();
    return;
  }
  let url;
  try {
    url = new URL(req.url, `http://127.0.0.1:${callbackPort}`);
  } catch {
    res.writeHead(400);
    res.end("bad request");
    return;
  }
  // 授权页白名单要求路径逐字是 /auth/callback（旧实现用 /xhx/callback，
  // 会被 k() 判非法并静默清空 redirect）。两个路径都接受，兼容旧链接与既有测试。
  if (url.pathname !== "/auth/callback" && url.pathname !== "/xhx/callback") {
    res.writeHead(404);
    res.end("not found");
    return;
  }
  const state = url.searchParams.get("state") || "";
  const code = url.searchParams.get("authorization_code") || url.searchParams.get("code") || "";
  const entry = pendingXhx.get(state);
  if (!entry) {
    res.writeHead(400);
    res.end("unknown state");
    return;
  }
  if (code) entry.code = code;
  res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
  res.end("authorization received");
}

async function ensureCallbackServer() {
  if (callbackPort) return callbackPort;
  if (callbackStarting) return callbackStarting;
  callbackStarting = new Promise((resolve, reject) => {
    const server = createServer(handleCallback);
    server.on("error", (err) => {
      callbackStarting = null;
      reject(err);
    });
    server.listen(0, "127.0.0.1", () => {
      callbackServer = server;
      callbackPort = server.address().port;
      // 回调口只服务于登录期间的一次性回调，不该把进程钉住：
      // 主 HTTP 服务才是本进程的存活依据，测试进程也要能正常退出。
      server.unref?.();
      resolve(callbackPort);
    });
  });
  return callbackStarting;
}

/**
 * 发起登录。
 * @param {object} [opts]
 * @param {boolean} [opts.manual] true = desktop 手动粘贴模式（服务器部署）；
 *   false/省略 = idea 自动回调模式（须浏览器与网关同机）。
 *   调用方无法判断时的兜底：本机回环请求按自动回调，其余按手动粘贴。
 * @returns {Promise<{flowId, authUrl, mode, autoCallback, redirect?}>}
 */
export async function startXiaohuanxiongLogin() {
  const state = newXhxState();
  const now = Date.now();
  for (const [key, value] of pendingXhx) {
    if (now - value.createdAt > 10 * 60_000) pendingXhx.delete(key);
  }
  pendingXhx.set(state, { state, code: null, createdAt: now });

  const port = await ensureCallbackServer();
  const redirect = `http://127.0.0.1:${port}/auth/callback`;
  // ── 官方桌面首登渠道（1.1.5 desktopLogin/webLogin 逐字）─────────────
  // login_source=desktop 让授权码按桌面登录归账（3000 永久奖励）；
  // desktop_callback=loopback 让授权页仍跳 HTTP loopback，而不是
  // office-raccoon://（Chrome 会静默丢弃自定义 scheme，用户拿不到链接）。
  // 服务器跨机时 127.0.0.1 打不开是正常的，地址栏完整链接可粘回。
  const q = new URLSearchParams({
    login_source: "desktop",
    desktop_callback: "loopback",
    appname: "办公小浣熊客户端",
    state,
    redirect,
  });
  return {
    flowId: state,
    authUrl: `${XHX_LOGIN_URL}?${q.toString()}`,
    mode: "loopback",
    // 同机部署时本机回调口真的会收到 code；跨机时靠用户粘贴
    autoCallback: true,
    redirect,
    hint: "登录并确认授权后浏览器会跳到 127.0.0.1（打不开是正常的），把地址栏整条链接复制粘回来",
  };
}

/**
 * 从回调链接里取出授权码与 state。
 * 认这些形态：
 *   http://127.0.0.1:PORT/auth/callback?authorization_code=…&state=…  （现行）
 *   http://127.0.0.1:PORT/xhx/callback?authorization_code=…&state=…   （历史链接）
 *   office-raccoon://auth/callback?code=…&state=…                     （旧桌面客户端）
 * 也接受用户只粘贴裸 code（授权码本身）的情形。
 * @returns {{code: string, state: string}}
 */
export function parseXiaohuanxiongCallback(callbackUrlOrCode) {
  const raw = String(callbackUrlOrCode || "").trim();
  if (!raw) throw new Error("缺少回调链接或授权码");
  // 裸 code：不是 URL 形态，也无 scheme
  if (!raw.includes("://") && !raw.includes("?")) return { code: raw, state: "" };
  let url;
  try {
    url = new URL(raw);
  } catch {
    // 既非合法 URL 又不像带 query 的链接，按裸 code 处理
    return { code: raw, state: "" };
  }
  const code =
    url.searchParams.get("authorization_code") ||
    url.searchParams.get("code") ||
    "";
  const state = url.searchParams.get("state") || "";
  if (!code) {
    // 最常见的粘贴错误：复制的还是 /authorize 或 /login 页地址（没走完授权）。
    const path = url.pathname;
    if (/\/login/.test(path)) {
      throw new Error(
        "这条是登录页链接，不是授权结果。请先在授权页完成登录，再点「确认授权」，浏览器会跳到 http://127.0.0.1:…（打不开是正常的）——把那时地址栏里的整条链接复制过来"
      );
    }
    if (/\/authorize/.test(path)) {
      throw new Error(
        "这条是授权页链接，还没走完授权。请在页面上点「登录并继续」→ 确认授权，浏览器跳走后（127.0.0.1 打不开是正常的）再复制地址栏链接"
      );
    }
    // 自定义 scheme 被浏览器拦截时会停在授权页，地址栏仍是 /authorize，
    // 这条提示兜住「已经点过授权但没拿到链接」的情况。
    throw new Error(
      "回调链接里没有授权码（authorization_code / code）。请确认页面上点了「确认授权」，并且复制的是跳转后地址栏里的那条（形如 http://127.0.0.1:数字/auth/callback?authorization_code=…）"
    );
  }
  return { code, state };
}

/** 校验并一次性消费 state；链接里没带 state 时放行（裸 code 粘贴场景）。 */
export function consumeXiaohuanxiongState(state) {
  const key = String(state || "");
  if (!key) return true;
  const entry = pendingXhx.get(key);
  if (!entry) throw new Error("state 不匹配或已过期，请重新发起登录");
  if (Date.now() - entry.createdAt > 10 * 60_000) {
    pendingXhx.delete(key);
    throw new Error("登录窗口已过期，请重新发起");
  }
  pendingXhx.delete(key);
  return true;
}

/** 手动粘贴模式：解析链接 → 校验 state → 换凭证。 */
export async function completeXiaohuanxiongLogin(callbackUrlOrCode) {
  const { code, state } = parseXiaohuanxiongCallback(callbackUrlOrCode);
  consumeXiaohuanxiongState(state);
  const result = await exchangeXiaohuanxiongCode(code);
  const desktopReward = await xiaohuanxiongDesktopReward(result.accessToken);
  return {
    provider: "xiaohuanxiong",
    accessToken: result.accessToken,
    refreshToken: result.refreshToken,
    expiresIn: result.expiresIn,
    meta: { userId: result.userId, loginVia: "desktop" },
    desktopReward,
  };
}

/** 等待本机回调收到 code 后换凭证。 */
export async function pollXiaohuanxiongLogin(flowId) {
  const entry = pendingXhx.get(flowId);
  if (!entry) throw new Error("登录会话不存在或已过期");
  if (Date.now() - entry.createdAt > 10 * 60_000) {
    pendingXhx.delete(flowId);
    throw new Error("登录窗口已过期，请重新发起");
  }
  if (!entry.code) return { status: "pending", message: "等待浏览器完成授权…" };
  const code = entry.code;
  pendingXhx.delete(flowId);
  const result = await exchangeXiaohuanxiongCode(code);
  const desktopReward = await xiaohuanxiongDesktopReward(result.accessToken);
  return {
    status: "ready",
    desktopReward,
    account: {
      provider: "xiaohuanxiong",
      accessToken: result.accessToken,
      refreshToken: result.refreshToken,
      expiresIn: result.expiresIn,
      meta: { userId: result.userId, loginVia: "desktop" },
    },
  };
}

/**
 * 用授权码换 token。
 *
 * 上游 2026-10-27 的错误码（实拉确认）：
 *   200035 authorization_code_not_found_error → 码无效/过期/已被使用
 *   200001 authorization_empty_error          → 没带码
 * 旧实现只把 `body.message` 抛出去，用户看到的是一句英文码，
 * 不知道该重试还是重登。这里按 code 给出可操作的中文说明。
 */
export async function exchangeXiaohuanxiongCode(code) {
  const trimmed = String(code || "").trim();
  if (!trimmed) throw new Error("授权码为空：请重新复制浏览器地址栏里的完整链接");
  const { res, body } = await requestJson(XHX_EXCHANGE_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ authorization_code: trimmed }),
  });
  const data = body?.data || body || {};
  const clean = (value) => String(value || "").trim().replace(/^Bearer\s+/i, "");
  const accessToken = clean(data.access_token || data.accessToken);
  const refreshToken = clean(data.refresh_token || data.refreshToken);
  if (!res.ok || !accessToken || !refreshToken) {
    const code = String(body?.code || "");
    const message = String(body?.message || body?.msg || "");
    if (code === "200035" || /authorization_code_not_found/i.test(message)) {
      throw new Error(
        "授权码无效或已过期（同一枚授权码只能换一次）。请在授权页重新点「登录并继续」→ 确认授权，然后用新链接重试"
      );
    }
    if (code === "200001" || /authorization_empty/i.test(message)) {
      throw new Error("授权码为空：粘回来的链接里没有 code 参数，请复制浏览器跳转后的完整地址");
    }
    if (code === "200003" || /authorization_verify/i.test(message)) {
      throw new Error("授权校验失败：请确认授权页上登录的是你自己的账号，并重新发起一次授权");
    }
    throw new Error(body?.message || body?.msg || `HTTP ${res.status}`);
  }
  return {
    accessToken,
    refreshToken,
    // 寿命口径与续期一致：JWT exp 优先（上游 expires_in 不可用），详见
    // xiaohuanxiongTokenLifetimeSeconds 的文件头注释。
    expiresIn: xiaohuanxiongTokenLifetimeSeconds(accessToken, {
      fallbackSeconds: Number(data.expires_in) > 0 ? Number(data.expires_in) : 3600,
    }),
    userId: data.user_id != null ? String(data.user_id) : null,
  };
}
