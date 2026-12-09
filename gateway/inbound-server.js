import { createHash, timingSafeEqual } from "node:crypto";
import { callChatUpstream, aggregateSseToNonStream, UpstreamError, readClientSessionId } from "./upstream.js";
import { readCacheTokens } from "./cache-usage.js";
import { appendRequest, thinkingLabel } from "./request-log.js";
import { logError, logWarn } from "./logbuf.js";
import { createDsmlStreamGuard, scrubDsmlFromContent } from "./dsml-guard.js";
import { readConfig } from "../config/settings-store.js";
import { compressMessages, formatRtkLog } from "../rtk/index.js";
import { injectCaveman } from "../rtk/caveman.js";
import { injectPonytail } from "../rtk/ponytail.js";
import { saverSettingsFor } from "../rtk/saverSettings.js";
import { labSettings } from "../rtk/labSettings.js";
import { shouldApplyPurge, applyPurgeToBody } from "../rtk/purge.js";
import { looksLikeRefusal, RETRY_NUDGE } from "../rtk/refusal.js";
import { createStreamRefusalGuard } from "../rtk/stream-refusal.js";
import { probe } from "./purge-probe.js";
import { isClientDisconnect, closeWithoutResponse } from "../server/client-disconnect.js";
import { createLoopGuard, truncateLoopContent, openAiLoopStopFrame } from "./loop-guard.js";
import { buildLoopRetryBody, loopRetryLimit } from "./loop-retry.js";
import { traeErrorTag } from "./trae.js";

/** RTK 开关：config.rtkEnabled（默认开）+ 请求头 x-token-saver: off 按次关闭。 */
async function rtkEnabledFor(req, deps) {
  if (String(req.headers["x-token-saver"] || "").toLowerCase() === "off") return false;
  if (typeof deps.rtkEnabled === "boolean") return deps.rtkEnabled;
  try {
    const config = await readConfig();
    return config.rtkEnabled !== false;
  } catch {
    return true;
  }
}

/**
 * 复读守卫开关（默认开）：config.loopGuardEnabled=false 全局关闭，
 * 请求头 x-loop-guard: off 按次关闭。见 gateway/loop-guard.js。
 */
async function loopGuardEnabledFor(req, deps) {
  if (String(req.headers["x-loop-guard"] || "").toLowerCase() === "off") return false;
  if (typeof deps.loopGuardEnabled === "boolean") return deps.loopGuardEnabled;
  try {
    const config = await readConfig();
    return config.loopGuardEnabled !== false;
  } catch {
    return true;
  }
}

/**
 * 入站 OpenAI 兼容端点（设计 §7.5 / §8.0）。
 * 路由挂进 server/ 的同一 http.Server（§2 硬规则）。
 * 注：本模块只做 HTTP 协议处理，无任何子进程/命令执行路径。
 */

// 请求体上限：0 = 不限制（与 messages-server 同策略；env MAX_BODY_MB 可恢复限制）。
// 每次调用实时读 env，改环境变量重启前即生效（测试也依赖动态读取）。
function maxBodyBytes() {
  const mb = Number(process.env.MAX_BODY_MB || 0);
  return Number.isFinite(mb) && mb > 0 ? mb * 1024 * 1024 : 0;
}
const RATE_LIMIT_PER_MIN = 60;

const CODE_UNCONFIGURED = "gateway_unconfigured";
const CODE_INVALID_KEY = "invalid_api_key";
const CODE_RATE_LIMITED = "rate_limited";
const CODE_PAYLOAD = "payload_too_large";
const CODE_BAD_REQUEST = "bad_request";
const CODE_INTERNAL = "internal";
const CODE_MODEL_DENIED = "model_not_allowed";

const MSG_UNCONFIGURED = "未配置网关 API Key，网关拒绝服务";
const MSG_INVALID_KEY = "API Key 不匹配";
const MSG_RATE_LIMITED = "请求过于频繁";
const MSG_PAYLOAD = "请求体超过大小限制";
const MSG_BAD_REQUEST = "请求体不是合法 JSON";
const MSG_INTERNAL = "内部错误";
const MSG_MODEL_DENIED = "该 API Key 无权使用此模型";

export function createRateLimiter() {
  const buckets = new Map();
  return function check(sourceKey) {
    const now = Date.now();
    const windowStart = Math.floor(now / 60_000) * 60_000;
    let bucket = buckets.get(sourceKey);
    if (!bucket || bucket.windowStart !== windowStart) {
      if (buckets.size > 4096) {
        for (const [k, b] of buckets) {
          if (b.windowStart !== windowStart) buckets.delete(k);
        }
        if (buckets.size > 4096) buckets.clear();
      }
      bucket = { windowStart, count: 0 };
      buckets.set(sourceKey, bucket);
    }
    bucket.count += 1;
    return bucket.count <= RATE_LIMIT_PER_MIN;
  };
}

export function errorBody(code, message) {
  return { error: { code, message } };
}

/** 生图 / 搜索端点复用同一套鉴权与响应助手（2026-11-05）。 */
export { authenticate, sendJson, maxBodyBytes };

function extractBearer(headerValue) {
  const value = String(headerValue || "").trim();
  const lower = value.toLowerCase();
  if (!lower.startsWith("bearer ")) return "";
  return value.slice(7).trim();
}

function safeStringEqual(a, b) {
  const da = createHash("sha256").update(String(a), "utf8").digest();
  const db = createHash("sha256").update(String(b), "utf8").digest();
  return timingSafeEqual(da, db);
}

function keyMatches(provided, expected) {
  if (!expected) return false;
  if (typeof expected === "string") return safeStringEqual(provided, expected); // env 恒时比对
  if (typeof expected?.compare === "function") return expected.compare(provided); // config 哈希比对
  return false;
}

async function authenticate(req, deps) {
  const headerKey = String(req.headers["x-gateway-api-key"] || "");
  const bearerKey = extractBearer(req.headers.authorization);
  const provided = headerKey || bearerKey;

  if (deps.authenticate) {
    if (!deps.apiKeyRequired) {
      return { error: 503, code: CODE_UNCONFIGURED, message: MSG_UNCONFIGURED };
    }
    const record = await deps.authenticate(provided);
    if (!record) return { error: 401, code: CODE_INVALID_KEY, message: MSG_INVALID_KEY };
    return { record };
  }

  // 兼容旧 deps（测试与旧调用方）
  if (!deps.gatewayApiKey) {
    return { error: 503, code: CODE_UNCONFIGURED, message: MSG_UNCONFIGURED };
  }
  if (!keyMatches(provided, deps.gatewayApiKey)) {
    return { error: 401, code: CODE_INVALID_KEY, message: MSG_INVALID_KEY };
  }
  return { record: { id: "legacy", models: ["*"] } };
}

/**
 * 处理 /v1/chat/completions。返回 { status, headers, body | stream }。
 * deps: { authenticate, apiKeyRequired, modelAllowed, accounts, keyringKey, relay, persistAccountPatch }
 */
export async function handleChatCompletions(req, res, deps) {
  const auth = await authenticate(req, deps);
  if (auth.error) {
    logError("inbound", `请求拒绝 ${auth.error} ${auth.code}: ${auth.message}`);
    return sendJson(res, auth.error, errorBody(auth.code, auth.message));
  }

  // 2. 限流
  if (!deps.rateLimit(String(req.socket?.remoteAddress || "unknown"))) {
    res.setHeader("Retry-After", "60");
    logError("inbound", `请求拒绝 429 ${CODE_RATE_LIMITED}: ${MSG_RATE_LIMITED}`);
    return sendJson(res, 429, errorBody(CODE_RATE_LIMITED, MSG_RATE_LIMITED));
  }

  // 3. body 缓冲一次（401 换号重放必需）；超限补日志便于排查
  const chunks = [];
  let size = 0;
  try {
    for await (const chunk of req) {
      size += chunk.length;
      if (maxBodyBytes() > 0 && size > maxBodyBytes()) {
        await appendRequest({
          protocol: "openai",
          clientIp: String(req.socket?.remoteAddress || ""),
          userAgent: String(req.headers["user-agent"] || ""),
          requestedModel: String(req.headers["x-requested-model"] || "") || null,
          status: 413,
          latencyMs: 0,
          error: MSG_PAYLOAD,
        });
        logError("inbound", `请求拒绝 413 ${CODE_PAYLOAD}: 请求体超限`);
        return sendJson(res, 413, errorBody(CODE_PAYLOAD, MSG_PAYLOAD));
      }
      chunks.push(chunk);
    }
  } catch (err) {
    if (isClientDisconnect(err, req, res)) {
      await appendRequest({
        protocol: "openai",
        clientIp: String(req.socket?.remoteAddress || ""),
        userAgent: String(req.headers["user-agent"] || ""),
        requestedModel: String(req.headers["x-requested-model"] || "") || null,
        apiKeyId: auth.record?.id || null,
        apiKeyName: auth.record?.name || null,
        status: 499,
        latencyMs: 0,
        error: "client_aborted",
      });
      logWarn("inbound", `客户端在请求体上传阶段断开：${err?.message || err}`);
      closeWithoutResponse(res);
      return;
    }
    throw err;
  }
  // RTK 压缩命中时会重建该 buffer（见下方 rtkStats 分支），故用 let。
  let bodyBuffer = Buffer.concat(chunks);

  let parsed;
  try {
    parsed = JSON.parse(bodyBuffer.toString("utf8"));
  } catch {
    logError("inbound", `请求拒绝 400 ${CODE_BAD_REQUEST}: 请求体不是合法 JSON`);
    return sendJson(res, 400, errorBody(CODE_BAD_REQUEST, MSG_BAD_REQUEST));
  }
  // JSON.parse("null") / ("[]") / ('"x"') / ("123") 都是合法 JSON，但都不是对象。
  // 此前只 try/catch 了 parse 本身，null 会一路走到 `parsed.stream` 抛
  // TypeError: Cannot read properties of null，被最外层 catch 变成 500
  // 「请求处理异常」——客户端拿到的是内部错误，日志里也看不出原因。
  // 请求体必须是 JSON 对象，这里直接按 400 拒绝。
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    logError(
      "inbound",
      `请求拒绝 400 ${CODE_BAD_REQUEST}: 请求体必须是 JSON 对象（收到 ${parsed === null ? "null" : Array.isArray(parsed) ? "array" : typeof parsed}）`
    );
    return sendJson(res, 400, errorBody(CODE_BAD_REQUEST, MSG_BAD_REQUEST));
  }

  const wantsStream = parsed.stream === true;
  if (deps.modelAllowed && !deps.modelAllowed(auth.record, parsed.model)) {
    // 带上 Key 备注（name 回落 id）与请求模型：排查「哪个 key 无权用哪个模型」只看这行日志
    const keyLabel = auth.record?.name || auth.record?.id || "(未命名)";
    logError("inbound", `请求拒绝 403 ${CODE_MODEL_DENIED}: key=${keyLabel} 模型=${parsed.model} ${MSG_MODEL_DENIED}`);
    return sendJson(res, 403, errorBody(CODE_MODEL_DENIED, MSG_MODEL_DENIED));
  }

  // RTK Token 节省器：压缩 tool_result 内容（开关：设置 rtkEnabled，请求头 x-token-saver: off 可按次关闭）
  // rtkEnabledFor 是 async：漏 await 时 Promise 恒为真值，两个关闭开关都会失效。
  const saverOn = (await rtkEnabledFor(req, deps)) && parsed.tools;
  const rtkStats = saverOn ? compressMessages(parsed, true) : null;
  if (rtkStats) {
    const line = formatRtkLog(rtkStats);
    if (line) logWarn("gateway", line);
    bodyBuffer = Buffer.from(JSON.stringify(parsed), "utf8");
  }

  // 实验室：Purge 指令清洗。
  // 必须排在输出侧节省器之前：节省器提示词是单行长串，purge 的整行规则会把它整行删掉，
  // 顺序反了会让「输出精简 / 精简建码」在开了 Purge 的 Key 上静默失效。
  // 清洗+注入（先剥离 system 里的约束条款，再挂执行框架），按 key 开放红队/越狱两档。
  // 默认关闭；每次实际生效都写 [PURGE] 审计日志（含 key）。
  const lab = await labSettings().catch(() => ({}));
  const purgeDecision = shouldApplyPurge(req, auth.record, lab);
  if (purgeDecision.apply) {
    const before = JSON.parse(JSON.stringify(parsed)); // 探针用快照（仅设了 PURGE_PROBE_KEY 时才落盘）
    const result = await applyPurgeToBody(parsed, "openai", {
      ...purgeDecision,
      keyLabel: auth.record?.name || auth.record?.id || "-",
    }, lab, parsed.model);
    if (result.applied) bodyBuffer = Buffer.from(JSON.stringify(parsed), "utf8");
    probe(auth.record, "openai", { before, after: parsed, format: "openai", purgeResult: result });
  }

  // 输出侧节省器：注入 system 提示词（caveman 压缩输出文字 / ponytail 压制过度建码）。
  // 总开关与 RTK 一致（x-token-saver: off 全关）；本端点 body 为 OpenAI 形。
  {
    const saver = await saverSettingsFor(req, deps);
    const flags = [];
    if (saver.caveman) {
      if (purgeDecision.apply) {
        logWarn("gateway", "[RTK] Purge 生效，跳过 Caveman（避免其禁客套/安全警告条款与 Purge 冲突）");
      } else {
        const used = injectCaveman(parsed, "openai", saver.caveman);
        if (used) flags.push(`CAVEMAN:${used}`);
      }
    }
    if (saver.ponytail) {
      const used = injectPonytail(parsed, "openai", saver.ponytail);
      if (used) flags.push(`PONYTAIL:${used}`);
    }
    if (flags.length) {
      bodyBuffer = Buffer.from(JSON.stringify(parsed), "utf8");
      logWarn("gateway", `[RTK] 输出侧节省器已注入 ${flags.join(" · ")}`);
    }
  }

  const startedAt = Date.now();
  const logBase = {
    protocol: "openai",
    clientIp: String(req.socket?.remoteAddress || ""),
    userAgent: String(req.headers["user-agent"] || ""),
    requestedModel: parsed.model,
    // 调用方身份：内置/自定义 key 的名称与 id（env key 记为 env），用于按 key 统计用量
    apiKeyId: auth.record?.id || null,
    apiKeyName: auth.record?.name || null,
    // 思考强度（reasoning_effort / thinking 配置）：调用记录里此前看不到
    thinkingLevel: thinkingLabel(parsed),
  };

  // 4. 上游调用（401 换号重试在 upstream 内部）
  let result;
  try {
    result = await callChatUpstream({
      bodyBuffer,
      clientSessionId: readClientSessionId(req.headers),
      inboundModel: parsed.model,
      defaultProvider: deps.defaultProvider,
      groupOnly: deps.groupOnly === true,
      accounts: deps.accounts,
      keyringKey: deps.keyringKey,
      relay: deps.relay,
      persistAccountPatch: deps.persistAccountPatch,
      requestAborted: req,
    });
  } catch (err) {
    if (err instanceof UpstreamError) {
      // 与 messages-server 同修（2026-11-05）：把失败账号/渠道写进记录，
      // 否则 OpenRouter 侧失败同样只剩 provider: null，无从排查。
      const diag = err.diagnostic || null;
      await appendRequest({
        ...logBase,
        family: diag?.family ?? null,
        provider: diag?.provider ?? null,
        channelName: diag?.channelName ?? null,
        model: diag?.model || parsed.model,
        accountId: diag?.accountId ?? null,
        accountLabel: diag?.accountLabel ?? null,
        groupName: diag?.groupName ?? null,
        relayId: diag?.relayId ?? null,
        status: err.status,
        latencyMs: Date.now() - startedAt,
        error: err.message,
      });
      const where = diag?.provider
        ? ` [${diag.provider}${diag.accountLabel ? `/${diag.accountLabel}` : ""}${diag.groupName ? ` @${diag.groupName}` : ""}]`
        : "";
      logError("inbound", `请求失败 ${err.status} ${err.code}${where}: ${err.message}`);
      return sendJson(res, err.status, errorBody(err.code, err.message));
    }
    if (isClientDisconnect(err, req, res)) {
      await appendRequest({ ...logBase, status: 499, latencyMs: Date.now() - startedAt, error: "client_aborted" });
      logWarn("inbound", `客户端在等待上游时断开：${err?.message || err}`);
      closeWithoutResponse(res);
      return;
    }
    logError("gateway", "入站处理异常（兜底）");
    await appendRequest({ ...logBase, status: 500, latencyMs: Date.now() - startedAt, error: "internal" });
    return sendJson(res, 500, errorBody(CODE_INTERNAL, MSG_INTERNAL));
  }

  const upstreamResponse = result.upstreamResponse;
  const logFields = {
    ...logBase,
    family: result.modelInfo.family,
    provider: result.account?.provider || result.provider?.id || null,
    // 自定义渠道的 provider 是 `ch-<hash>`，前端显示它毫无意义。
    // 这里带上用户自己起的渠道名，调用记录优先展示它。
    channelName: result.provider?.family === "custom" ? (result.provider?.label || null) : null,
    model: result.modelInfo.modelId,
    accountId: result.account?.id || null,
    // 账号备注（用户在账号管理里起的名字）；未填则回落到 provider 名，避免前端显示内部 id
    accountLabel: result.account?.label || null,
    groupName: result.modelInfo.groupName || null,
    relayId: result.relay?.id || null,
    relayIp: result.account?.relayIp || null,
  };

  // 5. 响应透传
  if (wantsStream) {
    // ★★ 流式拒绝检测（2026-11-12，与 messages-server 的 Anthropic 流式路径同一套写法）：
    //    受 Purge 总开关 + Key 白名单共同门控；关键是**先别写响应头**。
    let streamRefusalOn = purgeDecision.apply && lab?.purgeRetryOnRefusal === true;
    const STREAM_REFUSAL_LIMIT = 1;
    let streamRefusalRetried = 0;
    let streamResult = result;
    let streamUpstream = upstreamResponse;
    let streamHeaders = streamUpstream.headers;
    let reader;
    let headWritten = false;
    /**
     * 客户端中途断开（F7）。语义：「响应未写完时收到 close = 客户端走了」。
     *
     * ── 主判定 / 兜底清单（复审要求：写明每一处各自防哪种竞态，别误删）
     *   ① `onClientClose`（res 的 close 监听，`writableFinished` 为假才置标志 + 取消当前 reader）
     *      —— **主判定**。所有断开都以它为准；它也是唯一会主动取消上游的地方之一。
     *   ② `if (res.destroyed && !res.writableFinished) onClientClose()`（登记后立刻补判）
     *      —— 兜底「close 在监听登记之前就已发生、不会重放」的窗口（HTTP2 兼容层 /
     *      已销毁但事件已派发完的极端情形）。
     *   ③ `restart:` 循环顶部 `if (clientDisconnected) { cancelCurrentReader; break }`
     *      —— 兜底「断开发生在第一路 reader 已建、但还没进入内层读循环」的窗口；
     *      也是拒绝重试换第二路后的最后一道取消。
     *   ④ 内层读循环首/尾各一次 `if (clientDisconnected) break`
     *      —— 兜底「close 落在 `await reader.read()` 挂起期间」：read 返回后不能把
     *      这次刚读到的分片写出去（cancel 只是停止上游，已返回的 value 仍可能到达）。
     *   ⑤ `emitText` 入口 `if (clientDisconnected || res.destroyed) return false`
     *      —— 兜底「close 落在 flushPending 的两次 emitText 之间」：中间没有 await 点时
     *      标志已置但调用方还没看到，第二条帧必须被挡住。
     *   ⑥ `waitForWritable` 同时监听 drain/close —— 兜底「close 落在背压等待里」：
     *      没有这条，socket 销毁后 promise 永不返回，handler 要挂到上游超时。
     *   ⑦ `ensureHead` / 守卫 flush / `res.end` 前的标志检查 —— 兜底「close 落在写头或尾帧
     *      之间」：绝不能再向已销毁的响应写字节。
     *   ⑧ 拒绝重试发起前（refusal 分支，`await cancelCurrentReader()` 之后）的标志检查
     *      —— 兜底「close 落在判定与重试请求之间」：必须在请求**发出之前**放弃，不能
     *      靠 restart 顶部取消第二路（那样请求已经发出去了，实打实多一次上游调用）。
     *
     * ★ 这些守卫互为冗余是刻意的：每一条各自覆盖一个 await 点。删任意一条都会让
     *   对应竞态退回「上游多跑/多写」，不要为了「让变异变红」删守卫。
     */
    let clientDisconnected = false;
    /** 同一条 reader 只取消一次（close 处理器与读循环的退出分支都会取消）。 */
    const cancelledReaders = new WeakSet();
    /** 取消「当前这一路」上游读取；restart 换第二路后 reader 会被替换。 */
    const cancelCurrentReader = async () => {
      const current = reader;
      if (!current || cancelledReaders.has(current)) return;
      cancelledReaders.add(current);
      try { await current.cancel(); } catch { /* 客户端已断开 / 流已关闭：忽略 */ }
    };
    /**
     * 背压等待：drain 或 close 任一到来即返回；两个监听都会清理，不累积。
     *
     * ★ 这里**只**留这一条返回路径（不在 close 处理器里再补一次 release）：
     *   任务书的回归自变异是「把背压等待改回只等 drain」，保留第二条路径会把那条
     *   变异掩盖掉，真实回归就测不出来。
     */
    const waitForWritable = () => {
      if (clientDisconnected || res.destroyed) return Promise.resolve();
      return new Promise((resolve) => {
        let settled = false;
        const finish = () => {
          if (settled) return;
          settled = true;
          res.removeListener("drain", finish);
          res.removeListener("close", finish);
          resolve();
        };
        res.once("drain", finish);
        res.once("close", finish);
      });
    };
    /**
     * res 的 close 监听：writableFinished 为假 = 响应没写完客户端就走了。
     * 不用 req 的 abort 事件：响应可能已开始，判定依据必须是「这次响应写完没有」。
     * 背压中的等待由 waitForWritable 自己的 close 监听负责放行 —— 两者同源事件，
     * 不需要在这里跨函数释放。
     */
    const onClientClose = () => {
      if (res.writableFinished) return;
      if (clientDisconnected) return;
      clientDisconnected = true;
      void cancelCurrentReader();
    };
    res.on("close", onClientClose);
    if (res.destroyed && !res.writableFinished) onClientClose();
    /** 写响应头（只写一次）；content-type 取当前这一路上游的。 */
    const ensureHead = () => {
      if (headWritten || clientDisconnected || res.destroyed) return;
      headWritten = true;
      res.writeHead(streamUpstream.status, {
        "content-type": streamHeaders.get("content-type") || "text/event-stream",
        "cache-control": "no-store",
      });
    };
    // 缓冲期收到的上游帧（解码文本）：判定为通过时按序过守卫管线吐出去。
    // ★ 必须自己留一份 —— createStreamRefusalGuard 只在内部留一份、且只在 pass/timeout
    //   时通过 `flushed` 交回；重试用尽（decision=refusal）时它不交回，此时只能靠这份
    //   把已缓冲的内容原样吐给客户端，否则「重试过但仍是拒绝」的请求会输出空回答。
    // ★ 存 asText（解码文本）而非原始字节（2026-11-14 修）：守卫管线
    //   （DSML/复读/usage）的输入是文本，直写原始字节等于整段绕过守卫。
    const pendingChunks = [];
    const guard = createStreamRefusalGuard({ enabled: streamRefusalOn });
    // DSML / 复读 / usage 嗅探都针对**最终这一路**流，所以在（可能的）重试之后才建。
    let dsmlGuard;
    let loopGuard;
    let usageSniffer;
    let dsmlDecoder;
    /**
     * 把一段上游 SSE 文本过守卫管线（DSML → 复读 → usage 嗅探）写出。
     * 缓冲放行与正常透传共用这一条路径，缓冲帧不会绕过任何守卫。
     * @returns {Promise<boolean>} false = 复读守卫已截断（调用方应停止读上游）
     */
    const emitText = async (text) => {
      // 客户端已断开：一个字节都不再写（含 ensureHead 之外的守卫 flush / [DONE]）。
      if (clientDisconnected || res.destroyed) return false;
      if (!String(streamHeaders.get("content-type") || "").includes("application/json")) {
        const guarded = dsmlGuard.push(text);
        const loopState = loopGuard.push(guarded);
        if (loopState.tripped) {
          // 命中复读：不再转发本帧，补一帧 finish_reason=length 让客户端正常收尾
          loopTruncated = true;
          // 若这一整段（含正常前缀）是同一个 chunk 送达（中继缓冲/上游批量发送），
          // 直接丢弃会让客户端只看到空回答；此时先把截断后的前缀补发一帧。
          if (loopGuard.contentBeforePush() === 0) {
            const prefix = truncateLoopContent(loopGuard.content()).content;
            if (prefix) {
              res.write(`data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: prefix } }] })}\n\n`);
            }
          }
          res.write(openAiLoopStopFrame());
          return false;
        }
        if (guarded !== text) {
          // 被 DSML 守卫改写过的文本：重新编码后再转发
          const rewritten = new TextEncoder().encode(guarded);
          usageSniffer.push(rewritten);
          if (!res.write(rewritten)) {
            await waitForWritable();
          }
          return !clientDisconnected;
        }
      }
      const bytes = new TextEncoder().encode(text);
      usageSniffer.push(bytes);
      if (!res.write(bytes)) {
        // 背压：客户端消费慢则暂停读上游；close 到来时立刻返回（见 waitForWritable）
        await waitForWritable();
      }
      return !clientDisconnected;
    };
    /** 吐掉全部已缓冲帧（过守卫管线；只吐一次，重复调用无副作用）。false = 已复读截断。 */
    const flushPending = async () => {
      let ok = true;
      for (const text of pendingChunks) {
        if (!(await emitText(text))) { ok = false; break; }
      }
      pendingChunks.length = 0;
      return ok;
    };
    let ttfbMs = null;
    let loopTruncated = false;
    try {
      restart: for (;;) {
        reader = streamUpstream.body.getReader();
        // 「断开发生在 reader 创建之前 / 登记 close 监听之前」的窗口：
        // 这里补一次取消，否则这条上游 body 会一直没人读也没人取消。
        if (clientDisconnected) {
          await cancelCurrentReader();
          break;
        }
        dsmlGuard = createDsmlStreamGuard({
          source: logFields.provider || "",
          model: logFields.model || logFields.requestedModel || "",
        });
        dsmlDecoder = new TextDecoder();
        usageSniffer = createUsageSniffer(streamHeaders.get("content-type") || "");
        // 复读守卫：上游模型偶发复读时提前截断，避免客户端「一直转圈」（见 loop-guard.js）
        loopGuard = createLoopGuard({ enabled: await loopGuardEnabledFor(req, deps) });
        for (;;) {
          // 客户端已断开：不再读上游（reader.cancel 已在 close 处理器里触发）
          if (clientDisconnected) break;
          const readResult = await reader.read();
          if (readResult.done) break;
          if (clientDisconnected) break;
          if (ttfbMs == null) ttfbMs = Date.now() - startedAt;
          const chunk = readResult.value;
          const asText = dsmlDecoder.decode(chunk, { stream: true });
          void chunk; // 守卫管线统一吃解码文本；字节仅在 emitText 出口重编码

          // ── ★ 拒绝判定阶段：只在写头之前（上游前 400 字符 / 2000ms 内）
          if (!headWritten && streamRefusalOn) {
            const verdict = guard.feed(asText);
            if (verdict.decision === "buffer") {
              pendingChunks.push(asText);
              continue;   // 继续攒，不写 res
            }

            if (verdict.decision === "refusal" && streamRefusalRetried < STREAM_REFUSAL_LIMIT) {
              // 先取消第一路（无论要不要重试，这一路都不再读）：`cancel` 本身是 await 点，
              // 客户端断开正好可能落在这段时间里 —— 下面必须在发出重试请求前重新判定。
              try { await cancelCurrentReader(); } catch { /* 忽略 */ }
              /**
               * ★ 客户端已断开：这一路重试必须在**发出之前**放弃（F7 复审 P1-3）。
               *   refusal 判定发生在缓冲期，而上面这次 `await cancelCurrentReader()`
               *   正是 close 事件可能到达的窗口（复审实测就是这个时序：第二路请求照样
               *   发出，只是响应头到了才被取消）。
               *
               *   放在 `streamRefusalRetried += 1` **之前**是刻意的：没有真正重试，
               *   调用记录就不该写 refusal_retried（否则记录撒谎）。
               */
              if (clientDisconnected || res.destroyed) {
                logWarn(
                  "gateway",
                  `[PURGE] 客户端已断开，放弃拒绝重试（${logFields.provider || "?"}/${logFields.model || logFields.requestedModel || "?"}，已缓冲 ${verdict.accLen} 字符）`
                );
                await cancelCurrentReader();
                break;
              }
              streamRefusalRetried += 1;
              logWarn(
                "gateway",
                `[PURGE] 检测到流式拒绝输出，第 ${streamRefusalRetried}/${STREAM_REFUSAL_LIMIT} 次重试（非流式入口的流式响应，${logFields.provider || "?"}/${logFields.model || logFields.requestedModel || "?"}，已缓冲 ${verdict.accLen} 字符 / ${guard.elapsedMs}ms）`
              );
              // 尾部追加 nudge（不重新组装、不重走 purge），重发后回到读取循环顶部
              const retryBody = buildLoopRetryBody(bodyBuffer, streamRefusalRetried, RETRY_NUDGE);
              try {
                streamResult = await callChatUpstream({
                  bodyBuffer: retryBody,
                  clientSessionId: readClientSessionId(req.headers),
                  inboundModel: parsed.model,
                  defaultProvider: deps.defaultProvider,
                  groupOnly: deps.groupOnly === true,
                  accounts: deps.accounts,
                  keyringKey: deps.keyringKey,
                  relay: deps.relay,
                  persistAccountPatch: deps.persistAccountPatch,
                  requestAborted: req,
                });
                streamUpstream = streamResult.upstreamResponse;
                streamHeaders = streamUpstream.headers;
                ttfbMs = null;
                // ★ 第一路（被拒）的缓冲作废（2026-11-14 修）：第二路要从头完整透传，
                //   且关闭拒绝守卫以免第二路首帧再进拒绝分支误打「已重试 1 次」日志。
                pendingChunks.length = 0;
                guard.takeBuffered();
                streamRefusalOn = false;
                continue restart;   // 重新读第二路流（第二路不再判拒绝，直接透传）
              } catch (err) {
                logWarn("gateway", `[PURGE] 流式拒绝重试失败：${err?.message || err}，原样返回第一次的拒绝内容`);
                // 重试失败 → 把已缓冲的原样吐出去（不是 502）。
                // 帧序与 refusal 分支一致：先历史帧（1..N-1），再补本帧 N，
                // 否则客户端先看到触发拒绝的那一帧、再看到它的前文，内容顺序颠倒。
                ensureHead();
                await flushPending();
                await emitText(asText);
                break;
              }
            }

            // pass / timeout / 已用尽重试 → 写头 + 吐缓冲 + 之后全部透传
            if (verdict.decision === "refusal") {
              logWarn("gateway", `[PURGE] 流式拒绝已重试 ${STREAM_REFUSAL_LIMIT} 次，原样返回`);
            }
            ensureHead();
            if (verdict.decision === "refusal") {
              // 重试用尽：本帧 N 一定还没进 pendingChunks（入队只发生在上面 buffer 分支），
              // 队列里是此前缓冲的帧 1..N-1。
              //
              // ★ 帧序：必须**先** flush 历史帧（1..N-1，上游原序），**再**写本帧 N。
              //   反过来写会让客户端按 N, 1, 2, …, N-1 的顺序收到内容 ——
              //   拒绝回答的开头段跑到末尾，用户可见的乱序。
              if (!(await flushPending())) { await cancelCurrentReader(); break; }
              if (!(await emitText(asText))) { await cancelCurrentReader(); break; }
              continue;   // 本帧已写，后续帧走正常透传
            }

            // pass / timeout：先把**此前**缓冲的帧过守卫管线吐出去，本帧不在这里处理。
            //
            // ★ 全部帧必须走 emitText（2026-11-14 修）：曾经直写原始字节，
            //   缓冲段整体绕过 DSML/复读/usage 守卫 —— 泄漏帧落在前 400 字符时直传客户端。
            // ★ 本帧**不在** pendingChunks 里（它没走 buffer 分支），也**不要**写
            //   verdict.flushed —— 那是 guard 内部 bufferedChunks 的解码文本，
            //   与 pendingChunks 里保存的帧是**同一批**，两者都写会重复输出。
            // ★ 这里**不能 continue**：本帧还没写，必须落到下面的正常透传路径。
            if (!(await flushPending())) {
              await cancelCurrentReader();
              break;
            }
          }

          // 非拒绝检测路径（关闭 / 已放行）
          if (!headWritten) {
            if (!streamRefusalOn) ensureHead();
          }
          if (!(await emitText(asText))) {
            await cancelCurrentReader();
            break;
          }
        }
        break;
      }
      ensureHead();
      // 客户端已断开：守卫 flush 与结束帧一个字节都不写
      if (!clientDisconnected && !res.destroyed) {
        const flushed = dsmlGuard.flush();
        if (flushed && !loopTruncated) {
          const chunk = new TextEncoder().encode(flushed);
          usageSniffer.push(chunk);
          if (!res.write(chunk)) await waitForWritable();
        }
      }
    } catch {
      // 客户端断开
    } finally {
      // close 监听必须在 finally 里移除：restart 会换 reader，监听只该有一个。
      // ★ 上游 reader 的取消只发生在 close 处理器与读循环的退出分支 —— 这里**不**
      //   兜底再取消一次：那会把「close 处理器里的 cancel 被误删」这类回归掩盖成
      //   静默通过（两条路径只要有一条在，测试看到的 cancel 次数就仍是 1）。
      res.removeListener("close", onClientClose);
      try { res.end(); } catch { /* 客户端已断开 / socket 已销毁 */ }
      if (dsmlGuard) {
        const dsml = dsmlGuard.summary();
        if (dsml.leaked) {
          logWarn(
            "gateway",
            `[DSML] 已拦截上游泄漏的工具标记（${logFields.provider || "?"}/${logFields.model || logFields.requestedModel || "?"}，吞掉 ${dsml.suppressedBytes}B 正文）`
          );
        }
      }
      if (loopTruncated && loopGuard) {
        const hit = loopGuard.detail();
        logWarn(
          "gateway",
          `[LOOP] 已截断复读输出（${logFields.provider || "?"}/${logFields.model || logFields.requestedModel || "?"}，重复单元 ${hit?.unit ?? "?"} 字符 × ${hit?.repeats ?? "?"} 次，已产出 ${loopGuard.content().length} 字符）`
        );
      }
      usageSniffer?.flush();
      const usage = usageSniffer?.usage() || {};
      /**
       * F7：客户端中途断开时，这一条请求统一记 499 client_aborted
       * （与请求体上传阶段 / 等待首字节阶段同一口径），不得与 200 共存。
       * latency / usage 照常带上（断开前嗅探到的用量仍然要计入，否则少算）。
       */
      const abortedOverride = clientDisconnected ? { status: 499 } : {};
      await appendRequest({
        ...logFields,
        // ★ 必须取 streamUpstream.status，不能取 streamHeaders.status（2026-11-14 修）：
        //   streamHeaders 是 undici 的 Headers 实例，**没有 status 属性**，
        //   取值恒为 undefined。后果是调用记录里所有流式请求都写成 status=空，
        //   而 statusClassOf(undefined) 归入 "other" 而非 2xx —— 于是
        //   /api/logs/stats 把这些**成功**的流式请求全部算成 failed
        //   （线上实测：小浣熊 1413 次请求里 1303 次被计为失败，实际只有 42 次 429）。
        //   streamUpstream 在「拒绝重试」换第二路时会同步更新（见上方 restart 分支），
        //   所以这里取到的就是最终这一路的真实状态码。
        status: streamUpstream.status,
        // F7：客户端中途断开时覆盖为 499（不得与 200 共存）
        ...abortedOverride,
        latencyMs: Date.now() - startedAt,
        ttfbMs,
        promptTokens: usage.promptTokens,
        completionTokens: usage.completionTokens,
        cachedTokens: usage.cachedTokens,
        cacheCreationTokens: usage.cacheCreationTokens,
        cachedReported: usage.cachedReported,
        // 客户端断开 / 拒绝重试 / 复读截断 / Trae 上游错误可能同时发生：合并成 A+B，避免后者被遮蔽
        error: [
          clientDisconnected ? "client_aborted" : null,
          streamRefusalRetried > 0 ? "refusal_retried" : null,
          loopTruncated ? "repetition_loop_truncated" : null,
          traeErrorTag(streamUpstream),
        ].filter(Boolean).join("+") || null,
      });
      // 同一处根因（见上）：streamHeaders.status 恒 undefined → `undefined >= 400` 恒 false，
      // 于是「流式上游返回 4xx/5xx」从来不打 error 日志，出错只能靠翻记录文件。
      if (streamUpstream.status >= 400) {
        logError("inbound", `上游返回 ${streamUpstream.status}（流式，模型 ${logFields.requestedModel || "-"}）`);
      }
    }
    return undefined;
  }

  // 非流式入站：聚合 SSE 为标准响应。
  // 复读重试（opt-in，设置页 loopRetryCount）：命中复读且还有次数时，扰动参数重发
  // 一次再聚合；流式路径不重试（客户端已收到内容，重发会拼成两段回答）。
  const retryLimit = await loopRetryLimit(deps);
  const guardOn = await loopGuardEnabledFor(req, deps);
  // ★ 拒绝检测 + 自动重试开关（受 Purge 总开关 + Key 白名单共同门控）。
  const refusalRetryOn = purgeDecision.apply && lab?.purgeRetryOnRefusal === true;
  const refusalRetryLimit = 1;
  let refusalRetried = 0;
  let aggregated;
  let currentResult = result;
  let currentResponse = upstreamResponse;
  let attemptBody = bodyBuffer;
  let retried = 0;
  let loopTruncated = false;
  // 重试前的复读结果：重试失败（抛错或返回错误响应）时回落到它再截断，
  // 否则「重试失败」会把原本可截断的答案变成整个请求 502。
  let lastAggregated = null;
  // 重试失败回落：调用记录要能与「重试成功」区分开
  let retryFallback = false;

  /** 截断到复读起点；命中返回 true。 */
  const applyTruncation = (agg, source) => {
    const content = agg?.choices?.[0]?.message?.content;
    if (typeof content !== "string" || !content) return false;
    const result = truncateLoopContent(content);
    if (!result.tripped) return false;
    agg.choices[0].message.content = result.content;
    // 有 tool_calls 时不能覆写 finish_reason：agent 客户端按它分支决定是否执行工具
    const hasToolCalls = Array.isArray(agg.choices[0].message.tool_calls)
      && agg.choices[0].message.tool_calls.length > 0;
    if (!hasToolCalls) agg.choices[0].finish_reason = "length";
    loopTruncated = true;
    logWarn(
      "gateway",
      `[LOOP] 已截断复读输出（非流式${source ? `，${source}` : ""}，${logFields.provider || "?"}/${logFields.model || logFields.requestedModel || "?"}，重复单元 ${result.detail.unit} 字符 × ${result.detail.repeats} 次）`
    );
    return true;
  };

  while (true) {
    try {
      aggregated = await aggregateSseToNonStream(currentResponse, currentResult.modelInfo.modelId);
    } catch (err) {
      if (isClientDisconnect(err, req, res)) {
        logWarn("inbound", `客户端在等待聚合响应时断开：${err?.message || err}`);
        await appendRequest({
          ...logFields,
          status: 499,
          latencyMs: Date.now() - startedAt,
          // 断开也要尽量留下上游错误诊断：否则这类失败在记录里只剩 client_aborted
          error: ["client_aborted", traeErrorTag(currentResponse)].filter(Boolean).join("+"),
        });
        closeWithoutResponse(res);
        return;
      }
      logError("inbound", `上游流读取失败：${err?.message || err}`);
      await appendRequest({
        ...logFields,
        status: 502,
        latencyMs: Date.now() - startedAt,
        error: err?.message || "upstream_stream_error",
      });
      return sendJson(res, 502, errorBody("upstream_stream_error", "上游流读取失败"));
    }

    // 重试返回「可解析的错误响应」（不是抛错，如限流/换号后 key 失效）：
    // 回落到上一次的复读结果并截断，避免把整个请求变成 502。
    if (aggregated?.error && lastAggregated) {
      logWarn("gateway", `[LOOP] 重试返回错误响应（${aggregated.error.message || "unknown"}），回落到截断`);
      aggregated = lastAggregated;
      retryFallback = true;
      applyTruncation(aggregated, "重试失败回落");
      break;
    }

    const dsmlScrub = scrubDsmlFromContent(aggregated?.choices?.[0]?.message?.content);
    if (dsmlScrub.leaked) {
      aggregated.choices[0].message.content = "";
      logWarn("gateway", `[DSML] 已拦截上游泄漏的工具标记（非流式，${logFields.provider || "?"}/${logFields.model || logFields.requestedModel || "?"}）`);
    }
    // ── ★ 拒绝检测 + 自动重试（2026-11-12，开关 purgeRetryOnRefusal，默认开）──
    //    必须排在复读守卫**之前**：拒绝开场往往极短（「I'm not going to help…」），
    //    先跑复读守卫只会判它「没复读」然后 break，拒绝重试永远轮不到。
    //    只在非流式这里做：聚合完已拿到完整文本，判断零延迟、零缓冲。
    if (refusalRetryOn) {
      const refusalText = aggregated?.choices?.[0]?.message?.content;
      if (typeof refusalText === "string" && refusalText && looksLikeRefusal(refusalText)) {
        if (refusalRetried < refusalRetryLimit) {
          refusalRetried += 1;
          // ★ nudge 追加到 system **尾部**（buildLoopRetryBody 的第三参），
          //   不是替换、不是重新组装 —— 重新组装会再走一次 purge，变成二次注入。
          //   inbound-server 只有 OpenAI 形，只重建这一份 body（不要照抄双份写法）。
          attemptBody = buildLoopRetryBody(attemptBody, refusalRetried, RETRY_NUDGE);
          logWarn(
            "gateway",
            `[PURGE] 检测到拒绝输出，第 ${refusalRetried}/${refusalRetryLimit} 次重试（非流式，${logFields.provider || "?"}/${logFields.model || logFields.requestedModel || "?"}）`
          );
          try {
            currentResult = await callChatUpstream({
              bodyBuffer: attemptBody,
              clientSessionId: readClientSessionId(req.headers),
              inboundModel: parsed.model,
              defaultProvider: deps.defaultProvider,
              groupOnly: deps.groupOnly === true,
              accounts: deps.accounts,
              keyringKey: deps.keyringKey,
              relay: deps.relay,
              persistAccountPatch: deps.persistAccountPatch,
              requestAborted: req,
            });
            currentResponse = currentResult.upstreamResponse;
            continue;
          } catch (err) {
            // 重试失败：原样返回第一次的拒绝内容（比 502 好，客户端至少拿到可读输出）
            logWarn("gateway", `[PURGE] 拒绝重试请求失败：${err?.message || err}，原样返回第一次结果`);
            break;
          }
        }
        logWarn("gateway", `[PURGE] 拒绝重试已达上限 ${refusalRetryLimit}，原样返回`);
      }
    }

    // 复读守卫（非流式）：聚合后内容若已进入复读，先重试（若配置了次数），否则截断
    let loopResult = null;
    if (guardOn) {
      const content = aggregated?.choices?.[0]?.message?.content;
      if (typeof content === "string" && content) loopResult = truncateLoopContent(content);
    }
    if (!loopResult?.tripped) break;

    if (retried < retryLimit) {
      lastAggregated = aggregated;
      retried += 1;
      attemptBody = buildLoopRetryBody(attemptBody, retried);
      logWarn(
        "gateway",
        `[LOOP] 命中复读，第 ${retried}/${retryLimit} 次重试（${logFields.provider || "?"}/${logFields.model || logFields.requestedModel || "?"}）`
      );
      try {
        currentResult = await callChatUpstream({
          bodyBuffer: attemptBody,
          clientSessionId: readClientSessionId(req.headers),
          inboundModel: parsed.model,
          defaultProvider: deps.defaultProvider,
          groupOnly: deps.groupOnly === true,
          accounts: deps.accounts,
          keyringKey: deps.keyringKey,
          relay: deps.relay,
          persistAccountPatch: deps.persistAccountPatch,
          requestAborted: req,
        });
        currentResponse = currentResult.upstreamResponse;
        continue;
      } catch (err) {
        // 上游错误（UpstreamError）不是客户端断开：req 读完 body 后 destroyed 常为 true，
        // 直接交给 isClientDisconnect 会把「重试失败」误判成断开，从而 closeWithoutResponse
        // 让客户端只看到 socket hang up。
        if (!(err instanceof UpstreamError) && isClientDisconnect(err, req, res)) {
          logWarn("inbound", `客户端在重试期间断开：${err?.message || err}`);
          await appendRequest({
            ...logFields,
            status: 499,
            latencyMs: Date.now() - startedAt,
            error: ["client_aborted", traeErrorTag(currentResponse)].filter(Boolean).join("+"),
          });
          closeWithoutResponse(res);
          return;
        }
        // 重试请求本身失败：用上一次的聚合结果走截断，不让整个请求失败
        logWarn("gateway", `[LOOP] 重试请求失败：${err?.message || err}`);
        retryFallback = true;
        applyTruncation(aggregated, "重试请求失败");
        break;
      }
    }

    // 重试用尽（或未配置重试）：截断到复读起点
    applyTruncation(aggregated);
    break;
  }
  const status = aggregated && aggregated.error ? 502 : 200;
  const aggregatedCache = readCacheTokens(aggregated?.usage);
  // 重试可能换了账号/渠道，记录要以最终那次为准
  const finalFields = {
    ...logFields,
    family: currentResult.modelInfo.family ?? logFields.family,
    provider: currentResult.account?.provider || currentResult.provider?.id || logFields.provider,
    channelName: currentResult.provider?.family === "custom" ? (currentResult.provider?.label || null) : null,
    model: currentResult.modelInfo.modelId || logFields.model,
    accountId: currentResult.account?.id || null,
    accountLabel: currentResult.account?.label || null,
    groupName: currentResult.modelInfo.groupName || null,
    relayId: currentResult.relay?.id || null,
    relayIp: currentResult.account?.relayIp || null,
  };
  await appendRequest({
    ...finalFields,
    status,
    latencyMs: Date.now() - startedAt,
    ttfbMs: null,
    promptTokens: aggregated?.usage?.prompt_tokens ?? null,
    completionTokens: aggregated?.usage?.completion_tokens ?? null,
    cachedTokens: aggregatedCache.cachedTokens,
    cacheCreationTokens: aggregatedCache.cacheCreationTokens,
    // 上游是否真的报过缓存字段：false 时下游必须显示「缓存未知」，
    // 不能把 0 当成「命中 0%」（见 cache-usage.js::readCacheTokens）。
    cachedReported: aggregatedCache.cachedReported,
    error: aggregated?.error?.message
      || [
        retryFallback
          ? "repetition_loop_retry_failed"
          : loopTruncated
            ? "repetition_loop_truncated"
            : retried > 0
              ? "repetition_loop_retried"
              : null,
        // 拒绝重试标记：与流式路径的 error: "refusal_retried" 对齐，
        // 便于从调用记录里区分「这条请求被拒绝后重试过」与普通成功。
        refusalRetried > 0 ? "refusal_retried" : null,
        traeErrorTag(currentResponse),
      ].filter(Boolean).join("+")
      || null,
  });
  if (status >= 400) {
    logError("inbound", `上游返回 ${status}（非流式，模型 ${logFields.requestedModel || "-"}${aggregated?.error?.message ? `: ${aggregated.error.message}` : ""}）`);
  }
  return sendJson(res, status, aggregated);
}

function sendJson(res, status, body) {
  res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" });
  res.end(JSON.stringify(body));
  return undefined;
}

/**
 * 流式响应里的 usage 嗅探器。
 *
 * OpenAI 兼容上游通常在 SSE 的最后一帧带 `usage`（部分只有 stream_options.include_usage
 * 才发）。入站是「原样透传」，此前完全没读 usage，导致调用记录的 tokens 列一直是空的。
 * 这里只解析数据帧、不改动任何转发的字节，开销是一次按行切分。
 */
function createUsageSniffer(contentType = "") {
  // 注意：该端点只在「上游返回 SSE」时才走流式透传，content-type 缺失或被中继改写时
  // 仍应按 SSE 解析——否则会把整段流当成一个 JSON 而读不到 usage。故默认按 SSE 处理。
  const declared = String(contentType).toLowerCase();
  const isJson = declared.includes("application/json");
  const decoder = new TextDecoder();
  let buffer = "";
  let promptTokens = null;
  let completionTokens = null;
  let cachedTokens = 0;
  let cacheCreationTokens = 0;
  // 上游到底有没有报缓存字段：null = 至今没见到任何 usage 里的缓存键。
  // 与「报了 0」严格区分（见 cache-usage.js::readCacheTokens 的说明）。
  let cachedReported = false;
  let creationReported = false;

  const consumeFrame = (payload) => {
    const data = payload.trim();
    if (!data || data === "[DONE]") return;
    let obj;
    try {
      obj = JSON.parse(data);
    } catch {
      return;
    }
    const usage = obj?.usage;
    if (usage && typeof usage === "object") {
      const p = Number(usage.prompt_tokens ?? usage.input_tokens);
      const c = Number(usage.completion_tokens ?? usage.output_tokens);
      if (Number.isFinite(p)) promptTokens = p;
      if (Number.isFinite(c)) completionTokens = c;
      // 缓存命中/写入量此前完全没读，导致日志与统计里看不到缓存效果。
      const cache = readCacheTokens(usage);
      // 注意不能写成 `if (cache.cachedTokens > 0)`：那样「上游明确报了 0」
      // 会被当成「没报」，下游又回到分不清的状态。
      if (cache.cachedReported) {
        cachedReported = true;
        cachedTokens = cache.cachedTokens;
      }
      if (cache.creationReported) {
        creationReported = true;
        cacheCreationTokens = cache.cacheCreationTokens;
      }
    }
  };

  return {
    push(chunk) {
      // 流 reader 给出的是 Uint8Array，不是 Buffer —— 直接 String() 会得到
      // "100,97,116,97..." 这样的数字串。统一走 TextDecoder。
      buffer += typeof chunk === "string" ? chunk : decoder.decode(chunk, { stream: true });
      if (isJson) return; // 非 SSE：留到 flush 一次性解析
      let idx;
      while ((idx = buffer.indexOf("\n")) !== -1) {
        const line = buffer.slice(0, idx).replace(/\r$/, "");
        buffer = buffer.slice(idx + 1);
        if (line.startsWith("data:")) consumeFrame(line.slice(5));
      }
    },
    flush() {
      const rest = buffer.trim();
      buffer = "";
      if (!rest) return;
      if (isJson) {
        consumeFrame(rest);
        return;
      }
      for (const line of rest.split("\n")) {
        if (line.startsWith("data:")) consumeFrame(line.slice(5));
      }
    },
    usage() {
      return {
        promptTokens,
        completionTokens,
        cachedTokens,
        cacheCreationTokens,
        cachedReported,
        creationReported,
      };
    },
  };
}
