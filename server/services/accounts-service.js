import {
  readAccounts,
  writeAccounts,
  updateAccountLocked,
  keyringKey,
  sealOAuth,
  openOAuth,
  applyRefreshResult,
} from "../../accounts/store.js";
import { accountId } from "../../util/id.js";
import { tokenTail } from "../../util/token.js";
import { getProvider, providerMeta } from "../../accounts/providers.js";
import { requestState, pollUntilToken } from "../../accounts/oauth.js";
import { refreshToken as doRefresh, refreshMeta, isReloginRenewableMeta } from "../../accounts/refresh.js";
import { queryUsage } from "../../accounts/usage.js";
import { flowId } from "../../util/id.js";
import { createHash, randomBytes } from "node:crypto";
import { logError, logInfo } from "../../gateway/logbuf.js";
import { pruneGroupsWithoutAccounts } from "../../store/groups-store.js";
import { currentLoginRelayId } from "../../net/login-scope.js";

/**
 * 内存账号管理 + provider 适配（console-frontend-design §2 services/）。
 * OAuth/refresh/usage 一律 directFetch（OAuth 直连铁律）——本文件禁止 import relays/*。
 */

const FLOW_TTL_MS = 5 * 60 * 1000;
const USAGE_TTL_MS = 60_000;

/**
 * OpenCode Go 账号的三档套餐（面板账号卡可选）。quota-service 按它区分
 * 套餐标签（OpenCode Go / Go Plus / Go Teams）；usage 请求三档共用真实的
 * /zen/go/v1/usage，不因档位换端点。
 */
const OPENCODE_PLAN_VALUES = new Set(["go", "go-plus", "go-teams"]);
const OPENCODE_PLAN_DEFAULT = "go";

/**
 * 是否属于「密码重新登录」式可续期渠道。
 * 与 accounts/refresh.js 的 isReloginRenewableMeta 同口径：这类渠道没有
 * refresh_token，但能靠保存的凭据重新登录换取新 session，因此也算可续期。
 */
function isReloginRenewable(a) {
  return isReloginRenewableMeta(a.provider, a.meta);
}

const flows = new Map(); // flowId → { providerId, state, authUrl, createdAt, finalEvent, attempts }

export async function listAccounts() {
  const accounts = await readAccounts();
  return accounts.map((a) => accountForApi(a));
}

/**
 * 账号「是否过期」的判定口径。
 *
 * 原来只看 `oauth.expiresAt <= now` 就写死 status=expired。这对 Loomy / CatPaw
 * 这类渠道是错的：它们的 expiresIn 是**本地估算**（Loomy 写死 14 天、CatPaw 72 小时），
 * 上游并没有真的在那一刻作废 session。于是账号明明还能正常调用，面板却标「已过期」。
 *
 * 现在的口径：`expiresAt` 只用来表达「本地估算已经过了」，能不能用要看上游。
 * 真实可用性由探针（拉一次 /models）确认，结果缓存在 probe 里：
 *   probe.ok === true   → 上游接受了这个凭据，有效；同时把本地 expiresAt 顺延
 *   probe.ok === false  → 上游明确拒绝（401/403），才算失效
 *   probe 缺失/失败      → 无法确认，标 "unknown" 而不是猜 "expired"
 *
 * 注意 probe 只影响**展示与选号**，不影响凭据本身：探测失败不会写账号库。
 */
const PROBE_TTL_MS = 10 * 60 * 1000;

function isCredentialRejected(a) {
  // 只有上游明确拒绝过（401/403 落到了 lastError 或显式标记）才算失效。
  if (a.status === "credential_invalid") return true;
  return false;
}

function accountStatusFor(a, oauth, probe) {
  if (isCredentialRejected(a)) return "credential_invalid";

  const expiresAt = oauth?.expiresAt ? new Date(oauth.expiresAt).getTime() : null;
  const locallyExpired = Number.isFinite(expiresAt) && expiresAt <= Date.now();

  // 上游刚确认可用：即使本地估算已过期，也按有效处理（本地时钟/估算不可信）
  if (probe && probe.ok === true) return "valid";

  // 上游明确拒绝：这才是真失效
  if (probe && probe.ok === false && probe.authRejected) return "credential_invalid";

  if (!locallyExpired) return "valid";

  // 本地估算已过、但上游没有给出结论（超时 / 5xx / 空列表）→ **不能判过期**。
  // 这里曾经写成 `return probe ? "expired" : "unknown"`，于是探测超时（ok=null）
  // 反而把账号标成「已过期」—— 用户投诉的正是这种「没证据就下结论」。
  // 只有 probe.ok === false 才允许说 expired；拿不到证据一律 unknown。
  return "unknown";
}

/** 提取用于面板展示的凭据尾号（避免 CodeArts JSON 封包露出 `B"}}` 或 OfficeAce 露出 `.com`）。 */
function displayTokenTail(provider, accessToken, meta = null) {
  const raw = String(accessToken || "").trim();
  if (provider === "codearts") {
    let cred = meta?.codeartsCredential || null;
    if (raw.startsWith("{")) {
      try {
        const parsed = JSON.parse(raw);
        cred = parsed?.credential || parsed || cred;
      } catch { /* fallback to meta */ }
    }
    return tokenTail(String(cred?.accessKeyId || cred?.securityToken || ""));
  }
  if (provider === "officeace") {
    if (raw.startsWith("{")) {
      try {
        const parsed = JSON.parse(raw);
        return tokenTail(String(parsed?.modelAppKey || parsed?.key || ""));
      } catch { /* fallback */ }
    }
    const at = raw.lastIndexOf("@");
    const body = at > 0 ? raw.slice(0, at) : raw;
    const sep = body.indexOf("||");
    const key = sep >= 0 ? body.slice(0, sep) : body;
    return tokenTail(key || body);
  }
  return tokenTail(accessToken);
}

function accountForApi(a) {
  const oauth = openOAuth(keyringKey(), a.oauth);
  const probe = a.lastProbe || null;
  const expired = oauth.expiresAt ? new Date(oauth.expiresAt).getTime() <= Date.now() : false;
  const meta = providerMeta(a.provider) || {};
  const lastUsage = a.lastUsage && a.lastUsage.checkedAt
    ? {
        checkedAt: a.lastUsage.checkedAt,
        stale: Date.now() - new Date(a.lastUsage.checkedAt).getTime() > USAGE_TTL_MS,
        totalPoints: a.lastUsage.totalPoints || null,
      }
    : null;
  return {
    id: a.id,
    provider: a.provider,
    family: meta.family || a.provider,
    channel: meta.channel || a.provider,
    // ★ 2026-11-22：免密钥渠道标记与提示文案。
    //   审查抓到的「写了但没接」——这三个字段原本只在渠道常量里躺着，
    //   没有任何出口。这里跟到账号记录上，前端账号卡/渠道卡就能读到。
    //   只在有值时出现，普通渠道不会多出空字段。
    ...(meta.keyless === true ? { keyless: true } : {}),
    ...(meta.privacyNotice ? { privacyNotice: meta.privacyNotice } : {}),
    ...(meta.quotaNotice ? { quotaNotice: meta.quotaNotice } : {}),
    // OpenCode Go 的三档套餐选择（go/go-plus/go-teams）；非 opencode 渠道恒 null。
    // 前端账号卡据此回显套餐选择，quota-service 据此区分三档标签。
    opencodePlan:
      meta.family === "opencode" && OPENCODE_PLAN_VALUES.has(a.meta?.opencodePlan)
        ? a.meta.opencodePlan
        : null,
    // OpenDesign 控制台凭据：控制键是敏感值，只回「已填/未填」与 workspaceId，
    // 绝不把 vela_ctrl_… 明文塞进面板响应。
    odSessionSet: meta.family === "opendesign" && Boolean(a.meta?.session),
    odWorkspaceId: meta.family === "opendesign" ? (a.meta?.workspaceId || null) : null,
    providerLabel: getProvider(a.provider)?.label || a.provider,
    label: a.label || "",
    accessTokenTail: displayTokenTail(a.provider, oauth.accessToken, a.meta),
    hasRefreshToken: Boolean(oauth.refreshToken),
    // 「可续期」不等于「有 refresh_token」：Loomy 走密码重新登录续期，
    // 没有 refresh_token 也能自动续（见上方 isReloginRenewable）。
    refreshable: Boolean(oauth.refreshToken) || isReloginRenewable(a),
    enabled: a.enabled !== false,
    expiresAt: oauth.expiresAt,
    status: accountStatusFor(a, oauth, probe),
    // 本地估算口径（与 status 分开暴露）：前端可以据此提示
    // 「本地估算已过，但上游确认可用」，而不是直接显示已过期。
    locallyExpired: expired,
    lastProbe: probe
      ? { ok: probe.ok, at: probe.at, httpStatus: probe.httpStatus ?? null, models: probe.models ?? null }
      : null,
    lastError: a.lastError || null,
    // 自动续期的最近一次失败原因：账号失效时用户想知道「为什么没续上」，
    // 而不是只看到一个 expired 状态。见 account-maintenance.js。
    lastRefreshError: a.lastRefreshError || null,
    // 凭据形态直接暴露给前端：编辑弹窗据此提示当前是 API Key 还是 OAuth token。
    authStyle: a.meta?.authStyle || "bearer",
    relayId: a.relayId || null,
    relayIp: a.relayIp || null,
    lastUsage,
    lastTasks: a.lastTasks || null,
    // 设备绑定与最近签到日期：网关（gateway-hub）的 FRA 适配层用它们判断
    // 「已绑可信设备」和「今天领过没有」。只暴露这两个具体字段，不整包
    // 透传 meta —— meta 里还有 quotaExpiry / cooldownUntil 等内部调度状态。
    deviceId: a.meta?.deviceId || null,
    lastCheckin: a.meta?.lastCheckin || null,
  };
}

/**
 * 重登标记（进程内）：点击账号卡「重登」后登记 provider → accountId，
 * 下一次该渠道任意登录流程完成（都会走 importAccount）时**原地替换**该账号
 * 凭据——保留 id / 备注 / 中继绑定 / 启停状态，替代「删了再登、备注重来」。
 * 消费一次即失效；30 分钟未使用自动过期。
 *
 * ★ 2026-11-14 从 15 分钟提到 30 分钟（审计 P2）：扫码/设备码类流程的轮询上限是 10 分钟
 *   （monkeycode 微信轮询 deadline = 10min），加上用户中途去别处确认手机号/滑块，
 *   操作时长会擦到 15 分钟；一旦标记在登录完成前过期，这次「重登」就会退化成
 *   **新建账号**（用户看到重复账号），正是这个机制要避免的后果。
 */
const RELOGIN_MARK_TTL_MS = 30 * 60_000;
const reloginMarks = new Map(); // provider → { accountId, at }

/**
 * 凭据是「整段 Cookie」的渠道。
 *
 * 这些渠道的 accessToken 是一整条 Cookie 串（含 sessionid / BDUSS 等），
 * 长度上限必须远高于普通 Bearer token 的 4096 —— 百度与豆包的 Cookie
 * 带上埋点字段动辄数 KB，卡 4096 会让合法账号被拒收。
 *
 * ★ capy 存的不是 Cookie 串而是 Clerk 的 `__client` JWT（单个值）—— 但它是
 *   三段式 JWT，含会话元数据时同样会超过 4096，所以一并放宽。
 */
const cookieChannelProviders = new Set(["dumate", "kuku", "doubao-work", "capy"]);

export function setReloginMark(provider, accountId) {
  reloginMarks.set(String(provider), { accountId: String(accountId), at: Date.now() });
}

export function peekReloginMark(provider) {
  const mark = reloginMarks.get(String(provider));
  if (!mark) return null;
  if (Date.now() - mark.at > RELOGIN_MARK_TTL_MS) {
    reloginMarks.delete(String(provider));
    return null;
  }
  return mark.accountId;
}

export function clearReloginMark(provider) {
  reloginMarks.delete(String(provider));
}

/** CodeBuddy 会话身份：X-Conversation-Prompt-Cache-Key 的硬隔离因子（upstream.js）。
 * 取不到时返回 null——调用方宁可不带缓存键，也不允许跨账号共用。 */
function codebuddyUidFromToken(token) {
  try {
    const part = String(token).split(".")[1];
    if (!part) return null;
    const claims = JSON.parse(Buffer.from(part.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"));
    const uid = claims.sub || claims.uid || claims.user_id || claims.userId;
    return uid ? String(uid) : null;
  } catch {
    return null;
  }
}

export async function importAccount({ provider, accessToken, refreshToken: rt, label, relayId, relayIp, expiresIn, expiresAt, meta }, { replaceId = null } = {}) {
  if (!getProvider(provider)) {
    const err = new Error("provider 不受支持");
    err.code = "validation_failed";
    throw err;
  }
  const token = String(accessToken || "").trim();
  const maxTokenLength = cookieChannelProviders.has(provider) ? 16384 : 4096;
  if (token.length < 16 || token.length > maxTokenLength || /\r|\n/.test(token)) {
    const err = new Error(`access_token 长度须在 16–${maxTokenLength} 之间且不含换行`);
    err.code = "validation_failed";
    throw err;
  }
  let rtClean = null;
  if (rt != null && String(rt).trim() !== "") {
    rtClean = String(rt).trim();
    if (rtClean.length < 16 || rtClean.length > 4096 || /\r|\n/.test(rtClean)) {
      const err = new Error("refresh_token 长度须在 16–4096 之间且不含换行");
      err.code = "validation_failed";
      throw err;
    }
  }
  const accounts = await readAccounts();
  const baseMeta = meta && typeof meta === "object" ? { ...meta } : {};
  if (provider === "trae" || provider === "trae-intl") {
    if (!baseMeta.machineId) baseMeta.machineId = randomBytes(16).toString("hex");
    if (!baseMeta.deviceId) baseMeta.deviceId = randomBytes(16).toString("hex");
    if (!baseMeta.uid) {
      try {
        const part = token.split(".")[1];
        if (part) {
          const payload = JSON.parse(Buffer.from(part.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"));
          baseMeta.uid = payload.user_id || payload.sub || payload.uid || "";
        }
      } catch {
        baseMeta.uid = "";
      }
    }
    if (!baseMeta.uid) {
      const { traeUserInfo } = await import("../../gateway/trae.js");
      // 按区域取用户信息：CN 走 api.trae.com.cn / 国际走 icube-normal.trae.ai
      const info = await traeUserInfo(token, provider).catch(() => null);
      if (info) {
        baseMeta.uid = info.uid;
        baseMeta.nickname = info.nickname;
        baseMeta.enterpriseId = info.enterpriseId;
      }
    }
  }
  if ((provider === "qoder-cn" || provider === "qoder-intl") && !baseMeta.uid) {
    const { qoderUserInfo } = await import("../../gateway/qoder.js");
    const info = await qoderUserInfo(token, provider === "qoder-cn" ? "cn" : "intl").catch(() => null);
    if (info) {
      baseMeta.uid = info.id ? String(info.id) : "";
      baseMeta.nickname = info.name ? String(info.name) : "";
      baseMeta.userType = info.user_type ? String(info.user_type) : baseMeta.userType;
      baseMeta.realm = provider === "qoder-cn" ? "cn" : "intl";
    }
  }
  if (provider.startsWith("codebuddy-") && !baseMeta.uid) {
    // 缓存键此前从未带上 uid（登录落库不写它），X-Conversation-Prompt-Cache-Key
    // 的安全兜底一直处于「宁可不用缓存」状态，17 倍费用差从未生效。
    const uid = codebuddyUidFromToken(token);
    if (uid) baseMeta.uid = uid;
  }
  if (provider === "kimiwork" && !baseMeta.deviceId) {
    // 兜底导入（粘贴 access_token）时补设备指纹；SMS 登录路径已带。
    const { kimiworkDeviceId } = await import("../../gateway/kimiwork.js");
    baseMeta.deviceId = kimiworkDeviceId(baseMeta.userId || token);
  }
  if (provider === "accio" || provider === "accio-cn") {
    // 推理请求头 utdid（WAF 硬要求）。新账号口径 = 参考 credentials.rs::ensure_device(true)：
    // desktop-<uuid 去连字符>。导入时若已带合法 utdid / deviceId 则沿用那个值；
    // 都没有才生成新的随机设备号（之后一直复用，不再变）。
    // 从未落过设备标识的**存量**账号由 gateway/accio.js::accioDeviceId 按
    // userId/token 派生稳定的 desktop-<md5>，这里不回填随机值。
    const { accioHeaderSafe, newAccioDeviceId } = await import("../../gateway/accio.js");
    if (!accioHeaderSafe(baseMeta.utdid)) {
      baseMeta.utdid = accioHeaderSafe(baseMeta.deviceId) ? baseMeta.deviceId : newAccioDeviceId();
    }
  }
  if (provider.startsWith("autoclaw-")) {
    if (!baseMeta.deviceId) {
      baseMeta.deviceId = createHash("sha256").update(token).digest("hex").slice(0, 32);
    }
    baseMeta.realm = provider === "autoclaw-global" ? "global" : "cn";
  }
  if (provider === "codearts") {
    // 凭据是整块 AK/SK/STS + PKCE verifier + DPoP 私钥（少存一半，到期后就再也
    // 续不回来，只能重新走浏览器登录）。导入时 accessToken 参数即这份凭据的
    // JSON 串：镜像存进 meta.codeartsCredential（gateway/codearts.js 的
    // readCredential 先读 oauth.accessToken 载荷、缺失时回退 meta），
    // 刷新后的新凭据由 refreshCodearts 返回的 metaPatch 落回 meta。
    try {
      const parsed = JSON.parse(token);
      if (parsed && typeof parsed === "object") {
        baseMeta.codeartsCredential = parsed.credential && typeof parsed.credential === "object" ? parsed.credential : parsed;
        if (parsed.credential && typeof parsed.credential === "object") {
          // 载荷形态：accessToken 字段本身存整包，便于刷新后整块替换
          baseMeta.codeartsCredentialWrapped = true;
        }
      }
    } catch {
      // 非 JSON：交给 readCredential 判失败，导入不被拦（排障时看得见）
    }
  }
  const boundRelayId = relayId !== undefined ? relayId : currentLoginRelayId();
  const record = {
    id: accountId(),
    provider,
    label: label ? String(label).slice(0, 64) : "",
    createdAt: new Date().toISOString(),
    oauth: sealOAuth(keyringKey(), {
      accessToken: token,
      refreshToken: rtClean,
      // 到期时刻优先级（审计 F18）：
      //   ① expiresIn 与 expiresAt 都给 → sealOAuth 取更早的那个；
      //   ② 只给其中一个 → 用那个（**不再被下面的缺省冒充覆盖**）；
      //   ③ 两个都没给 → 渠道缺省：API Key（x-api-key）**不会过期**（此前按默认
      //      1 天写假过期时间，一天后面板标 expired，用户重登/重导 Key 也"还是
      //      过期"，BigModel/ZCode Key 账号实测踩坑，这里给 10 年）；autoclaw 28 天；
      //      其余 86400。
      //
      // ★ 2026-12-04（批 A 审查 P2-2）：StepCode 的手工导入也走同一条「10 年」缺省。
      //   它的模型凭据是 api_key（官方 `expires = Number.MAX_SAFE_INTEGER`，永不
      //   过期、不可刷新）；按 86400 落库会让账号一天后被判过期 → 聊天路径
      //   「临期续期」拿到只带 metaPatch 的结果 → 拿不到新 token，`Bearer undefined`。
      //   **不另开机制**：仍用这一条表达式，只把「永不过期的模型 key 渠道」集合从
      //   单一 `authStyle === "x-api-key"` 扩展出来（BigModel/ZCode 是显式声明
      //   authStyle 的；StepCode 的鉴权头是 Bearer，不能声明 x-api-key，否则
      //   headersFor 会改发 x-api-key，所以按 provider id 判定）。
      ...(Number(expiresIn) > 0 ? { expiresIn: Number(expiresIn) } : {}),
      ...(expiresAt != null && String(expiresAt).trim() !== "" ? { expiresAt } : {}),
      ...(Number(expiresIn) > 0 || (expiresAt != null && String(expiresAt).trim() !== "")
        ? {}
        : {
            expiresIn: baseMeta.authStyle === "x-api-key"
                || provider === "stepcode-cn" || provider === "stepcode-intl"
              ? 10 * 365 * 24 * 3600
              : provider.startsWith("autoclaw-") ? 28 * 24 * 3600 : 86400,
          }),
    }),
    enabled: true,
    relayId: boundRelayId ? String(boundRelayId) : null,
    relayIp: relayIp ? String(relayIp).trim() : null,
    meta: Object.keys(baseMeta).length ? baseMeta : null,
    lastUsage: null,
  };
  // 重登：目标账号存在且渠道一致 → 原地替换凭据，保留身份字段（id / 备注 /
  // 中继绑定 / 启停 / lastTasks）。显式 replaceId 优先；否则消费重登标记。
  // 放在 record 构建之后：直接复用已做完渠道级 meta 增强（uid 等）的产物。
  const targetId = replaceId || peekReloginMark(provider);
  if (targetId) {
    clearReloginMark(provider);
    const target = accounts.find((a) => a.id === targetId && a.provider === provider);
    if (target) {
      target.oauth = record.oauth;
      // meta 合并：新登录带回的键覆盖旧值（新的 uid / codeartsCredential 等），
      // 新登录没带的旧键保留（流程补充的 machineId / deviceId 等）；
      // 新登录完全没有 meta 时保留旧 meta（不清空）。
      if (record.meta) target.meta = { ...(target.meta || {}), ...record.meta };
      if (boundRelayId !== undefined) target.relayId = boundRelayId ? String(boundRelayId) : null;
      target.status = "valid";
      delete target.lastRefreshError;
      await writeAccounts(accounts);
      return accountForApi(target);
    }
    // 目标已被删除：走正常新建，不当成错误（用户删号后点了旧入口的重登）。
  }
  accounts.push(record);
  await writeAccounts(accounts);
  return accountForApi(record);
}

/** 更新账号的可编辑字段（label / enabled / relayId / relayIp / opencodePlan）。
 *
 * 校验与改写全部在 `updateAccountLocked` 的锁内跑：调用方可能拿着旧列表发
 * 编辑请求，锁外 read → 改 → writeAccounts 会把这段时间里续期落盘的新 token
 * 覆盖回旧值（MuseWeb Cookie / 各类一次性 refresh_token 尤其致命）。
 */
export async function updateAccount(id, patch = {}) {
  let saved = null;
  const written = await updateAccountLocked(id, (account) => {
    if (patch.label !== undefined) account.label = String(patch.label || "").slice(0, 64);
    if (patch.enabled !== undefined) account.enabled = Boolean(patch.enabled);
    if (patch.relayId !== undefined) account.relayId = patch.relayId ? String(patch.relayId) : null;
    if (patch.relayIp !== undefined) account.relayIp = patch.relayIp ? String(patch.relayIp).trim() : null;
    // OpenCode Go 套餐选择（go/go-plus/go-teams）：写入 meta.opencodePlan，
    // quota-service 的 opencodeQuota 按它区分三档标签。非法值明确拒绝（400），
    // 不静默回落默认档——用户选错了要看得见，而不是显示成 Go。
    // 仅 opencode 家族可设；其它渠道传了同样拒绝，不给「设了没用」的假象。
    if (patch.opencodePlan !== undefined) {
      if (providerMeta(account.provider)?.family !== "opencode") {
        const err = new Error("该渠道不支持套餐选择（仅 OpenCode 支持 go/go-plus/go-teams）");
        err.code = "validation_failed";
        throw err;
      }
      const plan = String(patch.opencodePlan || "").trim();
      if (!OPENCODE_PLAN_VALUES.has(plan)) {
        const err = new Error(`非法套餐 ${JSON.stringify(plan)}（可选：go / go-plus / go-teams）`);
        err.code = "validation_failed";
        throw err;
      }
      account.meta = { ...(account.meta || {}), opencodePlan: plan };
    }
    // OpenDesign 控制台控制键 + workspaceId（额度查询用；API Key 官方不支持，见 issue #8674）。
    // 仅 opendesign 家族可设；传空串表示清除。
    if (patch.odSession !== undefined || patch.odWorkspaceId !== undefined) {
      if (providerMeta(account.provider)?.family !== "opendesign") {
        const err = new Error("该渠道不支持控制键配置（仅 OpenDesign 支持）");
        err.code = "validation_failed";
        throw err;
      }
      const meta = { ...(account.meta || {}) };
      if (patch.odSession !== undefined) {
        const session = String(patch.odSession || "").trim();
        // Cookie 头可能很长（控制台一次会带多个 cookie），上限放宽到 8192
        if (session.length > 8192 || /\r|\n/.test(session)) {
          const err = new Error("控制台 Cookie/控制键长度须 ≤8192 且不含换行");
          err.code = "validation_failed";
          throw err;
        }
        if (session) meta.session = session;
        else delete meta.session;
      }
      if (patch.odWorkspaceId !== undefined) {
        const ws = String(patch.odWorkspaceId || "").trim();
        if (ws.length > 128 || /\s/.test(ws)) {
          const err = new Error("workspaceId 不能含空白且长度 ≤128");
          err.code = "validation_failed";
          throw err;
        }
        if (ws) meta.workspaceId = ws;
        else delete meta.workspaceId;
      }
      account.meta = meta;
    }
    // 覆盖凭据：把已登录账号的 OAuth token 换成平台 API Key（反之亦然）。
    // 校验口径与 importAccount 一致，避免写入超长/带换行的脏值。
    if (patch.accessToken !== undefined) {
      const token = String(patch.accessToken || "").trim();
      const maxTokenLength = cookieChannelProviders.has(account.provider) ? 16384 : 4096;
      if (token.length < 16 || token.length > maxTokenLength || /\r|\n/.test(token)) {
        const err = new Error(`access_token 长度须在 16–${maxTokenLength} 之间且不含换行`);
        err.code = "validation_failed";
        throw err;
      }
      const current = openOAuth(keyringKey(), account.oauth);
      // 到期时刻怎么处理（审查 P2-5）：
      // R2 之前 `expiresAt` 参数被 sealOAuth 忽略，这条路径实际落的是缺省 now+1 天；
      // R2 生效后「原样带旧 expiresAt」就会在旧值已过时落一个**过去的时刻**，
      // 面板立刻把这条账号标成已过期（探针实测）。取舍：
      //   · 旧到期仍在未来 → 沿用（换 token 不改变到期估算，这是 R2 的方向）；
      //   · 旧到期已过去 / 解析不出 → 不带，让 sealOAuth 回落渠道缺省（now+1 天，
      //     与这条路径改动前的行为一致，不回退）。
      const previousExpiry = Date.parse(String(current.expiresAt || ""));
      const keepExpiry = Number.isFinite(previousExpiry) && previousExpiry > Date.now()
        ? current.expiresAt
        : "";
      account.oauth = sealOAuth(keyringKey(), {
        accessToken: token,
        // 手填 API Key 不继承旧 refresh_token：两者是不同凭据体系，
        // 留着会让后续自动续期拿 API Key 去走 OAuth 刷新而被上游拒绝。
        refreshToken: patch.authStyle === "x-api-key" ? null : current.refreshToken,
        ...(keepExpiry ? { expiresAt: keepExpiry } : {}),
        obtainedAt: current.obtainedAt,
      });
      if (account.provider === "museweb") {
        // 续期优先读 meta.cookie；手工换 Cookie 时同步两份副本并丢弃旧 VM 派生状态。
        account.meta = { ...(account.meta || {}), cookie: token, vmId: "", notaryToken: "", lastProvisionError: "" };
      }
    }
    if (patch.authStyle !== undefined) {
      account.meta = { ...(account.meta || {}), authStyle: String(patch.authStyle) };
    }
    saved = account;
  });
  if (!written || !saved) {
    const err = new Error("账号不存在");
    err.code = "not_found";
    throw err;
  }
  return accountForApi(saved);
}

export async function deleteAccount(id) {
  const accounts = await readAccounts();
  const next = accounts.filter((a) => a.id !== id);
  await writeAccounts(next);
  const removed = next.length !== accounts.length;
  if (removed) await pruneGroupsWithoutAccounts();
  return removed;
}

/** 强制刷新。成功 204；失败抛 {code:"refresh_failed"}；不可刷新抛 {code:"not_refreshable"} */
export async function refreshAccount(id) {
  const accounts = await readAccounts();
  const account = accounts.find((a) => a.id === id);
  if (!account) {
    const err = new Error("账号不存在");
    err.code = "not_found";
    throw err;
  }
  const oauth = openOAuth(keyringKey(), account.oauth);
  if (!oauth.refreshToken) {
    const err = new Error("该账号没有 refresh_token，无法自动续期");
    err.code = "not_refreshable";
    throw err;
  }
  const refreshed = await doRefresh(account.provider, oauth.refreshToken, undefined, refreshMeta(account, oauth.accessToken));
  if (!refreshed) {
    logError("oauth", "token 刷新失败");
    const err = new Error("刷新失败（上游拒绝或不可达）");
    err.code = "refresh_failed";
    throw err;
  }
  // oauth 与 metaPatch 一起锁内落盘：并发维护/请求路径续期下不覆盖已轮换的 rt。
  await updateAccountLocked(account.id, (live) => {
    applyRefreshResult(live, refreshed);
    live.status = "valid";
    if (live.lastRefreshError) delete live.lastRefreshError;
  });
}

/** 查询用量（当前仅 CodeBuddy 支持；ZCode/Loomy 返回明确提示） */
export async function accountUsage(id, { relay = null } = {}) {
  const accounts = await readAccounts();
  const account = accounts.find((a) => a.id === id);
  if (!account) {
    const err = new Error("账号不存在");
    err.code = "not_found";
    throw err;
  }
  const family = providerMeta(account.provider)?.family;
  if (family !== "codebuddy") {
    const err = new Error("该 provider 暂不支持用量查询");
    err.code = "usage_unsupported";
    throw err;
  }
  let oauth = openOAuth(keyringKey(), account.oauth);
  if (oauth.expiresAt && new Date(oauth.expiresAt).getTime() <= Date.now() && oauth.refreshToken) {
    const refreshed = await doRefresh(account.provider, oauth.refreshToken, undefined, refreshMeta(account, oauth.accessToken));
    if (refreshed) {
      // oauth + metaPatch 一起落（CodeArts 凭据块在 meta 里）
      applyRefreshResult(account, refreshed);
      await writeAccounts(accounts);
      oauth = openOAuth(keyringKey(), account.oauth);
    }
  }
  const result = await queryUsage(account.provider, oauth.accessToken, { relay });
  if (!result.ok) {
    if (result.reason === "credential_invalid") {
      account.status = "credential_invalid";
      await writeAccounts(accounts);
    }
    const err = new Error(result.message || "用量查询失败");
    err.code = result.reason === "credential_invalid" ? "credential_invalid" : "usage_upstream_error";
    throw err;
  }
  const totalPoints = result.quotas["Total Points"] || null;
  account.lastUsage = {
    checkedAt: result.checkedAt,
    totalPoints: totalPoints ? { used: totalPoints.used, total: totalPoints.total } : null,
  };
  await writeAccounts(accounts);
  return { checkedAt: result.checkedAt, quotas: result.quotas, plan: result.plan };
}

/** serve 上游 401 刷新后的 token 回写（gateway/persistAccountPatch 落点）
 *
 * 401 强刷发生在锁外，调用方拿到的 token 可能是并发续期前的那一份；这里按
 * 账号 id 走 `updateAccountLocked`，在锁内重读最新记录再合并，避免把别人刚
 * 落盘的新 refresh_token 覆盖回旧值（轮换型渠道会因此在下一次续期被判失效）。
 */
export async function applyRefreshedToken(id, refreshed) {
  if (!refreshed || typeof refreshed !== "object") return false;
  return updateAccountLocked(id, (account) => {
    // 只带 metaPatch（聊天链路换钥落库）的 patch 不许动 oauth：sealOAuth 对缺省
    // token 会封出 null——access/refresh 一起被抹掉（2026-10-25 KimiWork 0365 实锤）。
    if (refreshed.accessToken || refreshed.refreshToken) {
      account.oauth = sealOAuth(keyringKey(), refreshed);
      account.status = "valid";
    }
    // CodeArts 等渠道的刷新会把新凭据整块塞在 metaPatch 里（短期材料 + 一次性
    // refresh token 是一体的，meta 不同步落盘的话下次刷新就用回旧 verifier/私钥）
    if (refreshed.metaPatch && typeof refreshed.metaPatch === "object") {
      account.meta = { ...(account.meta || {}), ...refreshed.metaPatch };
    }
    // 老账号补齐 uid（重登/导入都写 meta.uid 了；存量账号在下次续期时回填，
    // X-Conversation-Prompt-Cache-Key 从此可用，不必等用户重新登录）。
    if (account.provider.startsWith("codebuddy-") && !(account.meta?.uid)) {
      const uid = codebuddyUidFromToken(refreshed.accessToken || "");
      if (uid) account.meta = { ...(account.meta || {}), uid };
    }
  });
}

// ---------------------------------------------------------------------------
// OAuth flow（state 只存进程内 flow 表，不下发客户端）
// ---------------------------------------------------------------------------

export async function startOAuthFlow(providerId) {
  if (!getProvider(providerId)) {
    const err = new Error("provider 必须是 codebuddy-cn 或 codebuddy-intl");
    err.code = "validation_failed";
    throw err;
  }
  // 清理过期 flow
  const now = Date.now();
  for (const [id, flow] of flows) {
    if (now - flow.createdAt > FLOW_TTL_MS) flows.delete(id);
  }
  const { state, authUrl } = await requestState(providerId);
  const id = flowId();
  // ── 中继必须随 flow 一起记下（2026-11-04）──────────────────────
  // 这条链路是「POST start 建 flow → GET /oauth/:flowId 用 SSE 推进轮询」：
  //   · start 的 POST 带请求体，命中网关拦截器 → 作用域里有 relayId；
  //   · 但落盘发生在 SSE 那个 GET handler 里，而 **GET 没有请求体**，
  //     拦截器不会命中 → currentLoginRelayId() 读到 undefined。
  // 结果：CodeBuddy 这类走 SSE 轮询的渠道，选中继后账号依然落到 null，
  // 用户还得去账号列表再配一遍。所以在这里把 relayId 固化进 flow，
  // 落盘时显式传下去（importAccount 的 relayId 参数优先级高于作用域）。
  flows.set(id, {
    providerId,
    state,
    authUrl,
    createdAt: now,
    finalEvent: null,
    attempts: 0,
    relayId: currentLoginRelayId() ?? null,
  });
  return { flowId: id, authUrl };
}

export function getFlow(flowIdValue) {
  return flows.get(flowIdValue) || null;
}

/**
 * 推进 flow 的轮询循环（server 侧调用一次；终态写入 flow.finalEvent 供 SSE 回放）。
 * onEvent: (event) => void —— { event: "pending"|"success"|"timeout"|"failed", data }
 */
export function runOAuthFlowPolling(idValue, { onEvent, sleepFn } = {}) {
  const flow = flows.get(idValue);
  if (!flow) {
    const err = new Error("flow 不存在或已过期");
    err.code = "not_found";
    throw err;
  }
  const provider = getProvider(flow.providerId);
  return pollUntilToken(flow.providerId, flow.state, {
    pollIntervalMs: provider.oauth.pollInterval, // 5000ms（registry pollInterval）
    sleepFn,
    onAttempt: ({ attempts, result }) => {
      flow.attempts = attempts;
      if (result.kind === "pending") {
        const event = { event: "pending", data: { attempts } };
        onEvent(event);
      } else if (result.kind === "success") {
        // 成功事件在账号落盘后统一发出，避免 UI/CLI 收到两次 success。
      } else if (result.kind === "failed") {
        flow.finalEvent = { event: "failed", data: { message: result.message } };
        logError("oauth", `OAuth 失败：${result.message}`);
        onEvent(flow.finalEvent);
      }
    },
  }).then(async (result) => {
    if (result.kind === "success") {
      // 落盘走 importAccount（而非直接 push）：与所有登录入口同一道路，
      // 「重登」标记与渠道级 meta 增强（codebuddy 的 uid 提取等）在这里同样生效。
      //
      // relayId 显式传 flow.relayId：SSE 那条 GET 没有请求体，作用域里读不到，
      // 不显式传就会丢掉用户在登录卡上选的中继（见 startOAuthFlow 的注释）。
      const record = await importAccount({
        provider: flow.providerId,
        accessToken: result.tokens.accessToken,
        refreshToken: result.tokens.refreshToken,
        expiresIn: result.tokens.expiresIn,
        relayId: flow.relayId ?? undefined,
      });
      flow.finalEvent = { event: "success", data: { accountId: record.id } };
      logInfo("oauth", "OAuth 登录成功");
      onEvent(flow.finalEvent);
    } else if (result.kind === "timeout") {
      flow.finalEvent = { event: "timeout", data: {} };
      onEvent(flow.finalEvent);
    }
    return result;
  });
}
