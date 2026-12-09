import { readAccounts, openOAuth, keyringKey } from "../../accounts/store.js";
import { getProvider, headersFor } from "../../accounts/providers.js";
import { PROVIDER_MODELS, applyDynamicProviderModels } from "../../models/catalog.js";
import { opencodeRateFor, opencodeZenRateFor } from "../../models/opencode-rates.js";
import { fetchOpenCodeRates } from "../../gateway/opencode-pricing.js";
import { saveDynamicProviderModels, readDynamicModels } from "../../store/dynamic-models-store.js";
import { directFetch } from "../../net/direct-fetch.js";
import { runWithRelayFetch } from "../../net/relay-scope.js";
import { getRelay } from "../../store/relays-store.js";
import { relayFetch } from "../../relays/client.js";
import { readConfig } from "../../config/settings-store.js";

/**
 * 从各上游的模型列表接口刷新模型 id/名称/倍率。
 *
 * 不是所有渠道都有模型列表接口：CodeBuddy / ZCode / MiniMax / CatPaw / DuMate
 * 上游没有公开目录，刷新时会明确返回 unsupported，而不是假装成功。
 */

const SUPPORTED = new Set([
  "kimiwork",
  "kimicode",
  "zcode-zai",
  "zcode-bigmodel",
  "zcode-start-plan",
  "zcode-offpeak",
  "zcode-highspeed",
  "opencode-zen",
  "opencode-go",
  "opendesign",
  "mimo-plan",
  "xiaohuanxiong",
  "loomy",
  "trae",
  "qoder-cn",
  "qoder-intl",
  "qwenwork",
  "codebuddy-cn",
  "codebuddy-intl",
  "cline-free",
  "cline-pass",
  // ★ 2026-11-22：LobsterAI（有道）。GET /api/models/available，Bearer + 客户端能力头。
  "lobsterai",
  // ★ 2026-11-24：Capy（capy.ai）。GET /app/models，只收免费广告模型（isFirstPartyModel）。
  "capy",
  // 免密钥免费池（2026-11-22）：无账号、无 Key，清单直接拉
  "kilo-free",
  "opencode-zen-free",
  "catpaw",
  "autoclaw-cn",
  "autoclaw-global",
  "kuku",
  "monkeycode",
  "monkeycode-intl",
  "commandcode",
  "accio",
  "accio-cn",
  "officeace",
  "codearts",
  "minimax",
  "ollama",
  // 豆包工作模式：2026-11-15 实测上游**有**模型目录接口（brief_list，带 web 设备
  // 上下文），从「无接口」名单移出，见 gateway/doubao-work.js doubaoWorkLiveModels
  "doubao-work",
  // ★ 2026-12-04：StepCode（阶跃星辰桌面端）。GET {apiBase}/v1/models（Bearer 模型
  //   key），两变体都要登记，否则另一变体的刷新按钮报 model_refresh_unsupported。
  "stepcode-cn",
  "stepcode-intl",
]);

/**
 * 确认为「上游没有模型列表接口」的渠道 → 实证过的具体原因。
 *
 * 每次探测都留下结论，避免下次又从头试一遍；也让「刷新模型」的跳过行
 * 说清楚是被验证过的而不是没实现。
 */
const UNSUPPORTED_REASONS = {
  dumate: "已探测：/apis/{v1,v2}/models、/apis/v2/model/list、/api/dumate/*/model/list 全部 404（api not registered），上游没有公开模型列表接口；继续使用内置 25 个模型清单",
  // doubao-work 曾被列在这里（误信 doubao2api「model_item_key 来自客户端缓存」），
  // 2026-11-15 实测 /alice/slot/action_bar_v3/brief_list 就是模型目录接口，已移出。
};

// 在动态模型加载前快照静态 format，避免上一次刷新写入的 format 反过来
// 锁死后续刷新（例如 Go 的 Claude 曾被旧逻辑写成 openai）。
const STATIC_FORMATS = Object.fromEntries(
  Object.entries(PROVIDER_MODELS).map(([providerId, models]) => [
    providerId,
    new Map((models || []).filter((model) => model.format).map((model) => [model.id, model.format])),
  ])
);

function staticFormatMap(providerId) {
  return STATIC_FORMATS[providerId] || new Map();
}

/** 各 OpenCode 计划的内置倍率解析器（fetchOpenCodeRates 的离线兜底口径）。 */
const OPENCODE_RATE_RESOLVERS = {
  "opencode-go": opencodeRateFor,
  "opencode-zen": opencodeZenRateFor,
};

/**
 * 解析 OpenCode 上游模型列表并按**对应计划**的定价表挂倍率。
 *
 * @param {object} json 上游 /models 响应
 * @param {string} providerId "opencode-go" | "opencode-zen"
 * @param {(idOrName: string) => {rateMultiplier: number,...}|null} [rateFor]
 *   可选的预取倍率解析器（刷新时会传入实时抓取定价页得到的解析器，保持本函数
 *   可测/同步）；省略时回落到 models/opencode-rates.js 生成文件的内置表。
 */
export function parseOpenCodeModels(json, providerId, rateFor) {
  const resolveRate = rateFor || OPENCODE_RATE_RESOLVERS[providerId] || opencodeRateFor;
  const list = Array.isArray(json?.data) ? json.data : Array.isArray(json?.models) ? json.models : [];
  const formats = staticFormatMap(providerId);
  return list
    .filter((item) => item && typeof item.id === "string")
    // 仅 /responses 的模型（GPT/Grok/Muse/Gemini）当前没有对应翻译链路，刷新时剔除，
    // 避免模型列表里出现点了就 400 的条目。
    .filter((item) => !/^(gpt-|grok-|muse-|gemini-)/i.test(item.id))
    .map((item) => {
      const id = item.id;
      let format = formats.get(id);
      if (!format) {
        if (providerId === "opencode-zen") {
          format = /^(claude-|qwen3)/i.test(id) ? "anthropic" : "openai";
        } else if (providerId === "opencode-go") {
          // Go 的 Claude 模型只支持 Anthropic /messages，其余走 Chat Completions。
          format = /^claude-/i.test(id) ? "anthropic" : "openai";
        } else {
          format = "openai";
        }
      }
      const rate = resolveRate(id);
      return {
        id,
        name: item.name || item.display_name || id,
        format,
        // OpenCode 的免费模型统一以 -free 结尾（另有 big-pickle）。
        ...(/-free$/i.test(id) || id === "big-pickle" ? { rateMultiplier: 0 } : {}),
        // 定价倍率：优先用调用方传入的实时解析器（fetchOpenCodeRates 抓定价页算出），
        // 回落生成文件。按 id 回查；查不到（如无目录归属的模型）就不加字段，绝不猜。
        ...(rate ? {
          rateMultiplier: rate.rateMultiplier,
          ...(rate.planCostRatio != null ? { planCostRatio: rate.planCostRatio } : {}),
          ...(rate.costMultiplier != null ? { costMultiplier: rate.costMultiplier } : {}),
          ...(rate.valueMultiple != null ? { valueMultiple: rate.valueMultiple } : {}),
          ...(rate.monthlyLimitUsd != null ? { monthlyLimitUsd: rate.monthlyLimitUsd } : {}),
          ...(rate.tokenPrices ? { tokenPrices: rate.tokenPrices } : {}),
        } : {}),
      };
    });
}

async function fetchOpenCodeModels(providerId, token, rateFor) {
  const base = providerId === "opencode-zen"
    ? "https://opencode.ai/zen/v1/models"
    : "https://opencode.ai/zen/go/v1/models";
  const provider = getProvider(providerId);
  const res = await directFetch(base, {
    headers: { ...headersFor(provider, token), Accept: "application/json" },
    signal: AbortSignal.timeout(20000),
  });
  const json = await res.json().catch(() => null);
  if (!res.ok) throw new Error(`OpenCode HTTP ${res.status}`);
  return parseOpenCodeModels(json, providerId, rateFor);
}

export function parseXiaohuanxiongModels(json) {
  const root = json?.data && typeof json.data === "object" ? json.data : json;
  const categories = Array.isArray(root?.categories) ? root.categories : [];
  const out = [];
  const seen = new Set();
  for (const category of categories) {
    for (const item of Array.isArray(category?.models) ? category.models : []) {
      const id = String(item?.name || item?.model_name || "").trim();
      if (!id || seen.has(id)) continue;
      if (item?.visible === false) continue;
      seen.add(id);
      const rate = item?.billing_effective_multiplier ?? item?.billing_multiplier;
      out.push({
        id,
        // description 是英文模型名（如 GLM-5-3）；display_description 是中文用途说明，
        // 不放进模型名，避免模型列表整列都是中文描述。
        name: String(item?.description || item?.model_name || id).slice(0, 64),
        ...(rate != null ? { rateMultiplier: Number(rate) } : {}),
      });
    }
  }
  if (out.length === 0) throw new Error("小浣熊目录为空");
  return out;
}

async function fetchXiaohuanxiongModels(token) {
  // 身份头必须与真实对话同源（见 gateway/xiaohuanxiong.js 的
  // xiaohuanxiongDesktopHeaders 说明）：旧 UA 拉到的是另一份目录，
  // 里面列出的模型名发出去会被上游静默回落并照常扣积分。
  const { xiaohuanxiongDesktopHeaders } = await import("../../gateway/xiaohuanxiong.js");
  const res = await directFetch("https://xiaohuanxiong.com/api/web/llm/v2/model_catalog", {
    headers: xiaohuanxiongDesktopHeaders(token),
    signal: AbortSignal.timeout(20000),
  });
  const json = await res.json().catch(() => null);
  if (!res.ok) throw new Error(`小浣熊 HTTP ${res.status}`);
  if (json?.code != null && Number(json.code) !== 0) throw new Error(json?.message || `code=${json.code}`);
  return parseXiaohuanxiongModels(json);
}

export function parseLoomyModels(json) {
  const list = Array.isArray(json?.data) ? json.data : Array.isArray(json?.models) ? json.models : [];
  return list
    .filter((item) => item && typeof item.id === "string")
    .map((item) => {
      const rawName = String(item.name || item.id);
      // 上游倍率可能是半角 (x0.8) 或全角（x3.0）。
      const match = rawName.match(/[（(]\s*x\s*([\d.]+)\s*[)）]/i);
      const name = rawName
        .replace(/\s*[（(]\s*x\s*[\d.]+\s*[)）]\s*/gi, " ")
        .replace(/\s*[（(]\s*限时免费\s*[)）]\s*/g, " ")
        .replace(/\s+/g, " ")
        .trim() || item.id;
      return {
        id: item.id,
        name,
        ...(match ? { rateMultiplier: Number(match[1]) } : {}),
      };
    });
}

async function fetchLoomyModels(token) {
  const provider = getProvider("loomy");
  const res = await directFetch("https://loomyad.xunfei.cn/api/v1/models", {
    headers: { ...headersFor(provider, token), Accept: "application/json" },
    signal: AbortSignal.timeout(20000),
  });
  const json = await res.json().catch(() => null);
  if (!res.ok) throw new Error(`Loomy HTTP ${res.status}`);
  return parseLoomyModels(json);
}

function normalizeModelName(value) {
  return String(value || "").toLowerCase().replace(/[^a-z0-9]/g, "");
}

/** Trae 的 display_contact_config 是 JSON 字符串，里面带 consumption_rate。 */
function parseTraeRate(item) {
  let config = item?.display_contact_config;
  if (typeof config === "string") {
    try {
      config = JSON.parse(config);
    } catch {
      return null;
    }
  }
  const rate = Number(config?.consumption_rate?.data?.rate);
  return Number.isFinite(rate) && rate >= 0 ? rate : null;
}

export function parseCodeBuddyModels(json) {
  const rows = Array.isArray(json?.data?.models) ? json.data.models : [];
  const out = [];
  const seen = new Set();
  for (const item of rows) {
    const id = String(item?.id || "").trim();
    if (!id || id === "default" || /image/i.test(id) || seen.has(id)) continue;
    seen.add(id);
    const credits = String(item?.credits || "");
    const match = credits.match(/x\s*([\d.]+)/i);
    const rate = match ? Number(match[1]) : null;
    out.push({
      id,
      name: String(item?.name || id),
      ...(Number.isFinite(rate) ? { rateMultiplier: rate } : {}),
    });
  }
  if (out.length === 0) throw new Error("CodeBuddy 模型目录为空");
  return out;
}

async function fetchCodeBuddyModels(providerId, token, account) {
  const base = providerId === "codebuddy-cn" ? "https://copilot.tencent.com" : "https://www.codebuddy.ai";
  const provider = getProvider(providerId);
  const res = await directFetch(`${base}/v3/config`, {
    headers: { ...headersFor(provider, token, account.meta || {}), Accept: "application/json" },
    signal: AbortSignal.timeout(20_000),
  });
  const json = await res.json().catch(() => null);
  if (!res.ok) throw new Error(`CodeBuddy HTTP ${res.status}`);
  if (json?.code != null && Number(json.code) !== 0) throw new Error(json?.msg || `CodeBuddy code ${json.code}`);
  return parseCodeBuddyModels(json);
}

export function parseClineModels(json, providerId) {
  const pool = providerId === "cline-pass" ? "pass" : "free";
  const groups = {
    pass: Array.isArray(json?.clinePass) ? json.clinePass : [],
    free: Array.isArray(json?.free) ? json.free : [],
    recommended: Array.isArray(json?.recommended) ? json.recommended : [],
  };
  const rows = [
    ...groups[pool],
    ...groups.recommended.filter((item) => {
      const id = String(item?.id || "");
      if (pool === "free") return id.startsWith("cline-free/");
      return id.startsWith("cline-pass/");
    }),
  ];
  const out = [];
  const seen = new Set();
  for (const item of rows) {
    let id = String(item?.id || "").trim();
    if (!id || id.startsWith("cline-cloud/")) continue;
    id = id.replace(/^cline-(?:free|pass)\//, "");
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const name = String(item?.name || id).replace(/^cline-(?:free|pass)\//, "");
    out.push({
      id,
      name,
      ...(pool === "free" ? { rateMultiplier: 0 } : {}),
    });
  }
  if (out.length === 0) throw new Error(`Cline ${pool} 模型目录为空`);
  return out;
}

export function parseCatPawModels(json) {
  const rows = Array.isArray(json?.data) ? json.data : [];
  const out = [];
  const seen = new Set();
  for (const item of rows) {
    if (!item || item.provider === "USER_CUSTOM" || item.extendedInfo?.isAuto) continue;
    // 实测（2026-10-19）：目录里可见的模型，chat 后端不认的一律报
    // 「model 与 modelType 不能同时为空」（deepseek-v4.1-flash 刚上线时如此，
    // kimi-k3 等老模型不受影响）。上游 agent-stream 校验的是服务端 Java 枚举
    // ModelType（数字/名称/参数形态均被拒），在枚举放行前无法从客户端侧绕过。
    // 目录可见 ≠ 可用：chat 无法指定 model 的模型对网关没有意义，剔除，
    // 等上游配好后下次刷新自动回来。
    if (!item.catPawModelType && item.catPawModelType !== 0) continue;
    const id = String(item.modelTypeName || "").trim();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const name = String(item.extendedInfo?.modelCaptionZhCN || item.description || id);
    const rate = Number(item.extendedInfo?.rateMultiplier);
    out.push({
      id,
      name,
      ...(Number.isFinite(rate) && rate >= 0 ? { rateMultiplier: rate } : {}),
    });
  }
  if (out.length === 0) throw new Error("CatPaw 模型目录为空");
  return out;
}

async function fetchCatPawModels(token) {
  const res = await directFetch("https://ai.catpaw.meituan.com/api/agent/maas/model-types", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
      Cookie: `X-Passport-Token=${token}`,
      "User-Agent": "CatPaw",
    },
    body: JSON.stringify({ tenant: "CatDesk", scene: "CATX_APP", env: "EXTERNAL" }),
    signal: AbortSignal.timeout(30_000),
  });
  const json = await res.json().catch(() => null);
  if (!res.ok) throw new Error(`CatPaw HTTP ${res.status}`);
  return parseCatPawModels(json);
}

async function fetchClineModels(providerId) {
  const res = await directFetch("https://api.cline.bot/api/v1/ai/cline/recommended-models", {
    headers: { Accept: "application/json", "X-CLIENT-TYPE": "cline-sdk" },
    signal: AbortSignal.timeout(30_000),
  });
  const json = await res.json().catch(() => null);
  if (!res.ok) throw new Error(`Cline HTTP ${res.status}`);
  return parseClineModels(json, providerId);
}

/**
 * Kilo 免费池的模型清单（免密钥）。
 *
 * ── 只取 `isFree === true`
 *   网关共 470 个模型，其中 13 个免费（2026-11-22 实测）。其余是付费 id，
 *   无 Key 请求会 401/402 —— 进了目录就是「点开必报错」，所以必须在这里过滤。
 *   这条过滤是**唯一**免费判据，不要挪到调用侧。
 *
 * ── 上游把免费池下掉时明确报错，不返回空目录
 *   空目录会让整个渠道从模型页消失，用户会以为是我们的 bug。
 */
export async function fetchKiloModels(baseUrl = "https://ai-gateway.kilo.ai/api/v1/models") {
  const res = await directFetch(baseUrl, {
    headers: {
      Accept: "application/json",
      // 上游文档写明可选；带真值而不是伪装编辑器
      "http-referer": "https://kilo.ai/",
      "x-title": "free-riding-agent",
    },
    signal: AbortSignal.timeout(30_000),
  });
  const json = await res.json().catch(() => null);
  if (!res.ok) throw new Error(`Kilo HTTP ${res.status}`);
  const list = Array.isArray(json?.data) ? json.data : [];
  const free = list.filter((m) => m && m.isFree === true && typeof m.id === "string" && m.id);
  if (free.length === 0) {
    throw new Error("Kilo 未返回任何 isFree 模型（上游可能已调整免费池或字段）");
  }
  return free.map((m) => {
    const ctx = Number(m?.top_provider?.context_length);
    return {
      id: m.id,
      name: String(m.name || m.id),
      ...(Number.isFinite(ctx) && ctx > 0 ? { ctx } : {}),
    };
  });
}

/**
 * OpenCode Zen **匿名免费车道**的模型清单（免密钥）。
 *
 * ── 与已有 fetchOpenCodeModels 的区别
 *   已有那条打 `/zen/v1/models`（付费，需 Key）；这条打 `/inference/v1/models`
 *   （匿名）。清单是同一份模型宇宙，但免费车道只服务带 `-free` 后缀的子集 ——
 *   不按后缀过滤会让目录里出现一堆无 Key 必 401 的付费 id。
 *
 * ── 为什么按后缀而不是按字段
 *   实测这份清单没有 isFree / pricing 字段。`-free` 后缀是唯一可用判据，
 *   且与上游命名一致（deepseek-v4.1-flash-free / mimo-v2.6-flash-free …）。
 */
export async function fetchOpenCodeZenFreeModels(baseUrl = "https://opencode.ai/inference/v1/models") {
  const res = await directFetch(baseUrl, {
    headers: {
      Accept: "application/json",
      "User-Agent": "opencode/1.18.35",
      "x-opencode-client": "cli",
    },
    signal: AbortSignal.timeout(30_000),
  });
  const json = await res.json().catch(() => null);
  if (!res.ok) throw new Error(`OpenCode 免费车道 HTTP ${res.status}`);
  const list = Array.isArray(json?.data) ? json.data : Array.isArray(json) ? json : [];
  const free = list.filter((m) => m && typeof m.id === "string" && /-free$/.test(m.id));
  if (free.length === 0) throw new Error("OpenCode 免费车道未返回任何 -free 模型");
  return free.map((m) => ({ id: m.id, name: String(m.name || m.id) }));
}

export function parseTraeModels(json) {
  const list = Array.isArray(json?.config_info_list) ? json.config_info_list : [];
  // 上游 config 列表包含子 agent、摘要、自定义模型占位等内部配置；
  // 这些不是可选的聊天模型，且 display_name 有时与 config_name 对不上。
  const INTERNAL_CONFIG = /^(computer_use_subagent|browser_use_subagent|file_search_agent|explore_sub_agent|summary|sagitta|aquila|custom_model_)/i;
  return list
    .filter((item) => item && typeof item.config_name === "string")
    .filter((item) => item.config_switch !== false)
    .filter((item) => !INTERNAL_CONFIG.test(item.config_name))
    .map((item) => {
      const id = item.config_name;
      const display = String(item.display_config?.display_name || "").trim();
      const normalizedId = normalizeModelName(id);
      const normalizedDisplay = normalizeModelName(display);
      // 仅当 display_name 与 id 归一化后一致，或是 id 的尾段时才采用，
      // 避免上游把 A 模型显示成 B 模型的名字。
      const name =
        display &&
        display !== "-" &&
        normalizedDisplay &&
        (normalizedDisplay === normalizedId || normalizedId.endsWith(normalizedDisplay))
          ? display
          : id;
      const rate = parseTraeRate(item);
      return {
        id,
        name,
        ...(rate != null ? { rateMultiplier: rate } : {}),
      };
    });
}

async function fetchTraeModels(token, meta) {
  const { TRAE, traeHeaders } = await import("../../gateway/trae.js");
  let res;
  let lastError = null;
  for (const host of TRAE.agentHosts) {
    try {
      res = await directFetch(`${host}/api/ide/v1/get_detail_param`, {
        method: "POST",
        headers: traeHeaders(token, meta, { stream: false }),
        body: JSON.stringify({
          function: TRAE.function,
          config_names: null,
          need_prompt: false,
          current_config_info: null,
          poly_prompt: true,
          mode_type: null,
          agent_type: null,
        }),
        signal: AbortSignal.timeout(20000),
      });
      break;
    } catch (err) {
      lastError = err;
    }
  }
  if (!res) {
    const err = lastError || new Error("Trae 上游不可达");
    if (/私有|环回|保留/.test(err.message || "")) {
      throw new Error(
        `Trae 域名解析异常：${TRAE.agentHosts.join(" / ")} 被解析到本机/保留地址，请检查本机 DNS、hosts 或广告拦截`
      );
    }
    const cause = err.cause?.code || err.cause?.message || "";
    if (cause) throw new Error(`Trae 上游不可达（${TRAE.agentHosts.join(" / ")}）：${cause}`);
    throw err;
  }
  const json = await res.json().catch(() => null);
  if (!res.ok) throw new Error(`Trae HTTP ${res.status}`);
  return parseTraeModels(json);
}

async function resolveRefreshRelay(relayId, relayIp = null) {
  const globalRelayId = String((await readConfig().catch(() => null))?.defaultRelayId || "").trim();
  const effectiveId = String(relayId || "").trim() || globalRelayId;
  if (!effectiveId) return { fetchFn: null, relayId: null };
  const relay = await getRelay(effectiveId).catch(() => null);
  if (!relay || relay.enabled === false || relay.mock === true) return { fetchFn: null, relayId: null };
  const effectiveRelay = relayIp ? { ...relay, ip: relayIp } : relay;
  return { fetchFn: (url, init) => relayFetch(effectiveRelay, url, init), relayId: effectiveRelay.id };
}

async function tokenForAccount(providerId) {
  const accounts = await readAccounts();
  const account = accounts.find(
    (item) => item.provider === providerId && item.enabled !== false && item.status !== "credential_invalid"
  );
  if (!account) throw new Error("该渠道还没有可用账号");
  const oauth = openOAuth(keyringKey(), account.oauth);
  if (!oauth.accessToken) throw new Error("账号凭据不可用");
  return { token: oauth.accessToken, account };
}

export async function refreshProviderModels(providerId, { forceRates = false } = {}) {
  if (!SUPPORTED.has(providerId)) {
    const err = new Error("该渠道没有公开的模型列表接口，继续使用内置目录");
    err.code = "model_refresh_unsupported";
    throw err;
  }
  let models;
  let ratesOutcome = null;
  if (providerId === "cline-free" || providerId === "cline-pass") {
    // Cline 的模型目录是公开接口，不需要账号。
    models = await fetchClineModels(providerId);
  } else if (providerId === "kilo-free") {
    // ★ 免密钥渠道：**不能**走 tokenForAccount —— 那条路径会因为没有账号直接抛错。
    //   免费池的清单是公开接口，与 cline-free 同类，但判据不同（isFree 字段）。
    models = await fetchKiloModels();
  } else if (providerId === "opencode-zen-free") {
    // 同上：匿名免费车道清单，按 `-free` 后缀过滤。
    models = await fetchOpenCodeZenFreeModels();
  } else {
    const { token, account } = await tokenForAccount(providerId);
    const resolved = await resolveRefreshRelay(account?.relayId, account?.relayIp);
    await runWithRelayFetch(resolved.fetchFn, async () => {
      if (providerId === "codebuddy-cn" || providerId === "codebuddy-intl") {
        models = await fetchCodeBuddyModels(providerId, token, account);
      } else if (providerId === "opencode-zen" || providerId === "opencode-go") {
        // 定价倍率**实时抓取定价页优先**（用户要求：刷新时自动对比重算，不靠写死的
        // 数据）；抓取失败（网络/超时/页面布局变化）回落到生成文件并如实标注来源，
        // 绝不因定价页不可达让整个模型刷新失败。30 分钟进程内缓存防重复抓取，
        // 面板的显式刷新按钮传 forceRates 绕过。
        const plan = providerId === "opencode-zen" ? "zen" : "go";
        const pricing = await fetchOpenCodeRates({ plan, force: forceRates });
        ratesOutcome = { source: pricing.source, error: pricing.error || null };
        models = await fetchOpenCodeModels(providerId, token, pricing.rateFor);
      } else if (providerId === "opendesign") {
        // OpenDesign：GET https://amr-link.open-design.ai/v1/models（Bearer Key）。
        // 该渠道常量里的 Accept 是 SSE，拉目录时必须显式换成 JSON（见 gateway/opendesign.js）。
        const { opendesignModels } = await import("../../gateway/opendesign.js");
        const ids = await opendesignModels(token);
        // 倍率必须一起带上：applyDynamicProviderModels 会整表替换，只给 id 的话
        // 刷新后模型页会全部显示「倍率未公布」（实测踩过）。
        const { openDesignRateMap } = await import("../../gateway/opendesign-pricing.js");
        const pricing = await openDesignRateMap({ force: forceRates }).catch(() => ({ map: {}, source: "bundled", error: "抓取失败" }));
        ratesOutcome = { source: pricing.source, error: pricing.error || null };
        models = ids.map((m) => ({
          id: m.id,
          name: m.name || m.id,
          ...(pricing.map[m.id] !== undefined ? { rateMultiplier: pricing.map[m.id] } : {}),
        }));
      } else if (providerId === "mimo-plan") {
        const { mimoPlanModels } = await import("../../gateway/mimo-plan.js");
        models = await mimoPlanModels(token);
      } else if (providerId === "xiaohuanxiong") {
        models = await fetchXiaohuanxiongModels(token);
      } else if (providerId === "lobsterai") {
        // LobsterAI：通道里已实现带客户端能力头的拉取（缺能力头会少 kimi-k3），
        // 所以这里复用 gateway/lobsterai.js 的实现而不是重写一份请求。
        const { lobsteraiModels } = await import("../../gateway/lobsterai.js");
        models = await lobsteraiModels(account, token, directFetch);
      } else if (providerId === "capy") {
        // Capy：复用通道的会话/换票与 FirstParty 过滤（少一条过滤就会把付费模型暴露出去）。
        // 上下文/输出上限来自 limits；reasoning 档位来自 efforts。
        const { createCapySession, capyModels, isFirstPartyModel } = await import("../../gateway/capy.js");
        const session = createCapySession({ cookie: token, fetchFn: directFetch });
        const org = String(account?.meta?.orgId || "").trim();
        if (!org) throw new Error("该 Capy 账号缺少组织信息，请重新登录");
        const all = await capyModels(session, org, { freeOnly: false, signal: AbortSignal.timeout(30_000) });
        const free = all.filter(isFirstPartyModel);
        if (free.length === 0 && all.some((m) => m?.ads === true && m?.unavailable === "region")) {
          throw new Error("Capy 免费广告模型在当前出口地区不可用（region 限制），请为该账号绑定美国等支持的境外中继后重试");
        }
        models = free.map((m) => ({
          id: String(m.id),
          name: String(m.name || m.id),
          ...(m.limits?.context ? { context_length: Number(m.limits.context) } : {}),
          ...(m.limits?.output ? { max_output_tokens: Number(m.limits.output) } : {}),
          ...(Array.isArray(m.efforts) && m.efforts.length ? { reasoning_levels: m.efforts } : {}),
          ...(m.defaultEffort ? { reasoning_effort: m.defaultEffort } : {}),
        }));
      } else if (providerId === "loomy") {
        models = await fetchLoomyModels(token);
      } else if (providerId === "catpaw") {
        models = await fetchCatPawModels(token);
      } else if (providerId === "trae") {
        models = await fetchTraeModels(token, account.meta || {});
      } else if (providerId === "qoder-cn" || providerId === "qoder-intl") {
        const { qoderModels } = await import("../../gateway/qoder.js");
        models = await qoderModels(providerId, token, account);
      } else if (providerId === "qwenwork") {
        const { qwenworkModels } = await import("../../gateway/qwenwork.js");
        models = await qwenworkModels(token, account);
      } else if (providerId === "autoclaw-cn" || providerId === "autoclaw-global") {
        const { autoclawModels } = await import("../../gateway/autoclaw.js");
        models = await autoclawModels(providerId, token);
      } else if (providerId === "kuku") {
        const { kukuModels } = await import("../../gateway/kuku.js");
        // accountId：目录刷新同样会触发 STOKEN 自愈，结果要写回账号（N4）
        models = await kukuModels(token, { accountId: account?.id || "" });
      } else if (providerId === "monkeycode" || providerId === "monkeycode-intl") {
        const { monkeycodeModels } = await import("../../gateway/monkeycode.js");
        models = await monkeycodeModels(providerId, token, account.meta || {});
      } else if (providerId === "commandcode") {
        const { commandcodeModels } = await import("../../gateway/commandcode.js");
        models = await commandcodeModels(token);
        // 定价倍率：实时抓取 commandcode.ai/models 定价表（30 分钟缓存），
        // 失败回落生成文件 models/commandcode-rates.js；逐 id 匹配，查不到不加字段。
        const { resolveCommandCodeRate, fetchCommandCodeRates } = await import("../../gateway/commandcode-pricing.js");
        let ratesSource = "bundled";
        try {
          const rates = await fetchCommandCodeRates();
          ratesSource = rates.source;
        } catch {
          // 回落内置表（resolveCommandCodeRate 内部处理）
        }
        models = await Promise.all(
          models.map(async (m) => {
            const rate = (await resolveCommandCodeRate(m.id)) || (await resolveCommandCodeRate(m.name));
            return rate
              ? {
                  ...m,
                  rateMultiplier: rate.rateMultiplier,
                  costMultiplier: rate.costMultiplier,
                  blendedPerMTok: rate.blendedPerMTok,
                  tokenPrices: rate.tokenPrices,
                }
              : m;
          })
        );
        ratesOutcome = { source: ratesSource, error: null };
      } else if (providerId === "kimiwork") {
        const { kimiworkModels } = await import("../../gateway/kimiwork.js");
        models = await kimiworkModels(token, account.meta || {});
      } else if (providerId === "kimicode") {
        // KimiCode：GET api.kimi.com/coding/v1/models（桌面端同款，见 gateway/kimi-coding.js）
        const { kimiCodingModels } = await import("../../gateway/kimi-coding.js");
        models = await kimiCodingModels(token, account.meta || {});
      } else if (["zcode-zai", "zcode-bigmodel", "zcode-start-plan", "zcode-offpeak", "zcode-highspeed"].includes(providerId)) {
        // API Key 通道实拉平台目录；套餐平面没有独立目录接口，zcodeModels
        // 内部会回落到该套餐的静态模型表。旧条件只含前两个，套餐刷新直接
        // 落入「上游返回空模型列表」。
        const { zcodeModels } = await import("../../gateway/zcode-models.js");
        models = await zcodeModels(providerId, token);
      } else if (providerId === "minimax") {
        const { minimaxModels } = await import("../../gateway/minimax-models.js");
        models = await minimaxModels(token);
      } else if (providerId === "ollama") {
        const { ollamaModels } = await import("../../gateway/ollama.js");
        models = await ollamaModels(token, { fetchFn: resolved.fetchFn || undefined });
      } else if (providerId === "accio" || providerId === "accio-cn") {
        // Accio 双渠道：POST /api/llm/config（v2 回落），body {token, supportAutoModel:true}
        // （gateway/accio.js accioModels，与 上游 models.rs 同源）
        const { accioModels } = await import("../../gateway/accio.js");
        models = await accioModels(token, providerId);
      } else if (providerId === "officeace") {
        // OfficeAce：GET {网关基址}/v2/models，只用网关 Basic（不需控制面签名）。
        // 之前报「上游没有公开模型列表接口」是**事实错误**（上游实测 models.rs
        // 走的就是它），只是我们没实现；实现后不再落入 unsupported 分支。
        const { officeAceModels } = await import("../../gateway/officeace.js");
        models = await officeAceModels(token, account.meta || {});
      } else if (providerId === "codearts") {
        // CodeArts 三源目录（agent detail + builtin + benefit 网关）。实现一直在
        // gateway/codearts.js::codeartsCatalog，但**从未接线**——于是面板永远只有
        // 静态兜底表，上游给的每模型倍率（credit[].ratio）也一直没进倍率列。
        const { codeartsCatalog, readCredential } = await import("../../gateway/codearts.js");
        const credential = readCredential(account);
        if (!credential) throw new Error("CodeArts 凭据缺失，请重新登录");
        // 注意返回形状是 { models, warnings }，不是裸数组（三个源各自可能部分失败，
        // warnings 用来留痕）。取 models，别把整个对象当数组往下传。
        const catalog = await codeartsCatalog(credential);
        models = catalog?.models;
        if (!Array.isArray(models) || models.length === 0) {
          throw new Error(catalog?.warnings?.[0] || "CodeArts 目录为空");
        }
      } else if (providerId === "doubao-work") {
        // 豆包工作模式：POST /alice/slot/action_bar_v3/brief_list（官方模型目录，
        // 2026-11-15 实测接线；query 须带 chat 页 web_id 设备上下文）。token 即该
        // 账号的 Cookie 串。live 条目已带 rateMultiplier/desc/reasoning_effort。
        const { doubaoWorkLiveModels } = await import("../../gateway/doubao-work.js");
        const live = await doubaoWorkLiveModels(token, account.meta || {});
        models = live.map((m) => ({
          id: m.id,
          name: m.name || m.id,
          ...(m.rateMultiplier !== null ? { rateMultiplier: m.rateMultiplier } : {}),
          desc: [
            `model_item_key=${m.key}`,
            `item_id=${m.itemId}`,
            m.window ? `窗口 ${Math.round(m.window / 1000)}k` : "",
            m.ratio ? `倍率 ${m.ratio}` : "",
            `思考 ${m.reasoningEffort}`,
          ].filter(Boolean).join(" · "),
        }));
      } else if (providerId === "stepcode-cn" || providerId === "stepcode-intl") {
        // StepCode（阶跃星辰桌面端）：GET {apiBase}/v1/models（Bearer 模型 key；
        // 国际版打 .ai）。目录条目已带 contextWindow / maxOutputTokens /
        // supportsReasoning / reasoningEfforts（缺失档位由通道内查详情端点）。
        // 与静态表合并的规则在 gateway/stepcode.js::stepcodeModels。
        const { stepcodeModels } = await import("../../gateway/stepcode.js");
        models = await stepcodeModels({ token, account, providerId });
      }
    }, { relayId: resolved.relayId, provider: providerId });
  }
  if (!models || models.length === 0) throw new Error("上游返回空模型列表");
  const previousCount = (PROVIDER_MODELS[providerId] || []).length;
  await saveDynamicProviderModels(providerId, models);
  applyDynamicProviderModels(providerId, models);
  return {
    provider: providerId,
    count: models.length,
    removed: Math.max(0, previousCount - models.length),
    models,
    // 倍率来源（仅 OpenCode 渠道）：live = 实时抓取定价页重算；bundled = 定价页
    // 不可达，用了生成文件兜底（ratesError 带原因）——面板据此向用户说明。
    ...(ratesOutcome
      ? {
          ratesSource: ratesOutcome.source,
          ...(ratesOutcome.error ? { ratesError: ratesOutcome.error } : {}),
        }
      : {}),
  };
}

export async function refreshAllModels({ forceRates = false } = {}) {
  const accounts = await readAccounts();
  const providers = [...new Set(accounts.map((a) => a.provider))];
  const results = [];
  for (const providerId of providers) {
    if (!SUPPORTED.has(providerId)) {
      // 已知「确实没有列表接口」的渠道给出实证过的具体原因，
      // 不用笼统文案 —— 用户点刷新时才知道是被验证过的，而不是没实现。
      results.push({
        provider: providerId,
        ok: false,
        skipped: true,
        reason: UNSUPPORTED_REASONS[providerId] || "上游没有公开模型列表接口，继续使用内置目录",
      });
      continue;
    }
    try {
      const result = await refreshProviderModels(providerId, { forceRates });
      results.push({ ...result, ok: true });
    } catch (err) {
      results.push({ provider: providerId, ok: false, error: err.message || String(err) });
    }
  }
  // 自定义渠道也要刷：它们不在 accounts 里（凭据存在 custom-channels.json），
  // 此前「刷新上游模型」只遍历账号渠道，自定义渠道的模型只能靠编辑弹窗里
  // 单独点「拉取」。这里补上，让一个按钮刷全部。
  results.push(...(await refreshCustomChannelModels()));
  return results;
}

/**
 * 刷新所有自定义渠道的模型列表。
 *
 * 与内置渠道的区别：自定义渠道的模型**直接写回渠道配置**（custom-channels.json），
 * 不进动态模型表 —— 因为自定义渠道的模型列表就是渠道自身的一个字段
 *（`resolveCustomModel` 按 `channel.models` 校验），两处存会产生分叉。
 */
export async function refreshCustomChannelModels() {
  const { readCustomChannels, writeCustomChannels } = await import("../../store/custom-channels-store.js");
  let channels;
  try {
    channels = await readCustomChannels({ withSecrets: true });
  } catch (err) {
    return [{ provider: "custom", ok: false, error: `自定义渠道读取失败：${err.message || err}` }];
  }
  const enabled = channels.filter((channel) => channel.enabled !== false);
  if (enabled.length === 0) return [];
  const { fetchRemoteModels } = await import("../../store/custom-channel-models.js");
  const globalRelayId = String((await readConfig().catch(() => null))?.defaultRelayId || "").trim() || null;
  const results = [];
  let changed = false;
  for (const channel of enabled) {
    const apiKey = channel.apiKeys?.[0]?.apiKey || channel.apiKey || null;
    let outcome;
    try {
      outcome = await fetchRemoteModels({
        baseUrl: channel.baseUrl,
        protocol: channel.protocol,
        auth: channel.auth,
        authHeader: channel.authHeader || "",
        apiKey,
        relayId: channel.relayId || null,
        globalRelayId,
      });
    } catch (err) {
      outcome = { ok: false, error: err.message || String(err) };
    }
    if (!outcome.ok) {
      // 单渠道失败不影响其它渠道；原因原样带上（无 /models 端点 / 鉴权失败 / 超时）
      results.push({ provider: channel.id, name: channel.name, ok: false, error: outcome.error });
      continue;
    }
    // 保留手工补充过的条目（上游没返回但用户明确要留的）——按 id 并集，
    // 上游顺序在前，手工追加的排在后面。否则一次刷新会把用户手填的模型冲掉。
    const upstream = outcome.models;
    const manual = (Array.isArray(channel.models) ? channel.models : []).filter((id) => !upstream.includes(id));
    const next = [...upstream, ...manual];
    const same = next.length === (channel.models || []).length
      && next.every((id, index) => channel.models[index] === id);
    if (!same) {
      channel.models = next;
      changed = true;
    }
    results.push({
      provider: channel.id,
      name: channel.name,
      ok: true,
      count: upstream.length,
      kept: manual.length,
      models: next,
    });
  }
  if (changed) {
    // 落盘前重读：刷新期间用户可能在编辑弹窗里改过渠道（避免整份旧快照回写）
    const latest = await readCustomChannels();
    const byId = new Map(channels.map((c) => [c.id, c]));
    for (const current of latest) {
      const updated = byId.get(current.id);
      if (updated && Array.isArray(updated.models)) current.models = updated.models;
    }
    await writeCustomChannels(latest);
  }
  return results;
}

export async function dynamicModelStatus() {
  const data = await readDynamicModels();
  return Object.fromEntries(
    Object.entries(data.providers || {}).map(([id, entry]) => [
      id,
      { updatedAt: entry?.updatedAt || null, count: Array.isArray(entry?.models) ? entry.models.length : 0 },
    ])
  );
}
