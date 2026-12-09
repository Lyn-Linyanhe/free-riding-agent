/**
 * 缓存 token 字段的统一读取。
 *
 * 各上游对「命中缓存的输入」用的字段名互不相同，且这个数字此前在网关里
 * 完全没有采集——嗅探器只取 prompt_tokens/completion_tokens，于是缓存命中的
 * 事实一路丢到日志、聚合和前端之外，界面上永远看不到命中率。
 *
 * 语义约定（与 protocol/anthropic.js 的转换保持一致）：
 *   cachedTokens        缓存 **读取** 量（命中），是 promptTokens 的子集
 *   cacheCreationTokens 缓存 **写入** 量，是 promptTokens 的子集
 * 两者都只做「读取」，不改变 prompt 口径；OpenAI 形上游的 prompt_tokens 已含
 * 缓存部分，Anthropic 形上游的 input_tokens 则不含——差异由调用方按各自口径处理。
 */

const num = (v) => {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : 0;
};

/** 字段存在且是数字（含 0）才算「上报过」；null / 缺失 / 非数字都算没报。 */
const reportedNum = (v) => {
  if (v === null || v === undefined || v === "") return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
};

/**
 * 从任意形态的 usage 对象里读出缓存读取 / 写入量。
 *
 * ── `cachedReported` 为什么必须单独给（2026-12-09 实测）──────────
 * 上游对「缓存」有两种完全不同的表达，而它们此前被压成同一个 0：
 *
 *   ① 真的没命中   → `"prompt_tokens_details": {"cached_tokens": 0}`
 *   ② 压根没这个字段 → `"prompt_tokens_details": {}`（小浣熊实测就是这种）
 *   ③ 整条 usage 都没有 → 上游没回 usage
 *
 * 小浣熊的 `sn-deepseek-v4-1-flash-1017` 实测回的是 ②：空对象。旧实现读成
 * `cachedTokens: 0`，下游于是把它当「命中 0%」记进调用记录 —— 而实际上游只是
 * 没告诉我们。这正是 xhx2api 那边 2026-12 专门修过的同一个坑（那里叫
 * `cached_reported`），本仓库此前没有这个区分。
 *
 * 三者的下游语义不同：
 *   ① 命中率 0%，可以参与统计
 *   ② 缓存未知，不能算进命中率分母，界面上应显示「未知」而不是 0%
 *   ③ 整条 usage 缺失，token 数本身也不可信
 *
 * @param {object|null|undefined} usage
 * @returns {{cachedTokens:number, cacheCreationTokens:number, cachedReported:boolean, creationReported:boolean, usagePresent:boolean}}
 */
export function readCacheTokens(usage) {
  if (!usage || typeof usage !== "object") {
    return {
      cachedTokens: 0,
      cacheCreationTokens: 0,
      cachedReported: false,
      creationReported: false,
      usagePresent: false,
    };
  }
  // 逐个候选字段探测：命中任一「存在且是数字」即视为上报过（哪怕值是 0）。
  const cachedCandidates = [
    usage.prompt_tokens_details?.cached_tokens,
    usage.cached_tokens,
    usage.cache_read_input_tokens,
    usage.prompt_cache_hit_tokens,        // DeepSeek
    usage.cachedContentTokenCount,        // Gemini
    usage.cacheReadInputTokens,
  ];
  const creationCandidates = [
    usage.cache_creation_input_tokens,
    usage.prompt_tokens_details?.cache_creation_tokens,
    usage.cacheCreationInputTokens,
  ];

  let cachedTokens = 0;
  let cachedReported = false;
  for (const raw of cachedCandidates) {
    const n = reportedNum(raw);
    if (n === null) continue;
    cachedReported = true;
    // 多个字段同时出现时取最大（与旧实现 `a || b || c` 的语义一致：
    // 非零优先；这里额外保留「全 0 也算上报」的信息）。
    if (n > cachedTokens) cachedTokens = n;
  }

  let cacheCreationTokens = 0;
  let creationReported = false;
  for (const raw of creationCandidates) {
    const n = reportedNum(raw);
    if (n === null) continue;
    creationReported = true;
    if (n > cacheCreationTokens) cacheCreationTokens = n;
  }

  return {
    cachedTokens,
    cacheCreationTokens,
    cachedReported,
    creationReported,
    usagePresent: true,
  };
}

/**
 * 把缓存量转成 Anthropic usage 需要的形态。
 *
 * Anthropic 的约定是 input_tokens **不含**缓存读取部分，命中量单独放在
 * cache_read_input_tokens / cache_creation_input_tokens 里；
 * 而 OpenAI 形上游报的 prompt_tokens **已含**缓存。直接照搬会把命中量
 * 算进 input_tokens，客户端据此算出的上下文体积和命中率都会失真。
 *
 * @param {number} promptTokens 上游口径的输入总量（含缓存）
 * @param {number} cachedTokens  缓存读取量
 * @param {number} cacheCreationTokens 缓存写入量
 * @returns {{input_tokens:number, cache_read_input_tokens:number, cache_creation_input_tokens:number}}
 */
export function toAnthropicInputUsage(promptTokens, cachedTokens, cacheCreationTokens) {
  const prompt = num(promptTokens);
  const cached = num(cachedTokens);
  const creation = num(cacheCreationTokens);
  // 缓存量理论上不会超过输入总量；上游偶发不一致时按不超出处理，避免出现负数 input_tokens。
  const billedInput = Math.max(0, prompt - cached - creation);
  const usage = { input_tokens: billedInput };
  if (cached > 0) usage.cache_read_input_tokens = cached;
  if (creation > 0) usage.cache_creation_input_tokens = creation;
  return usage;
}

/** 输入总量 = 非缓存输入 + 缓存读取 + 缓存写入（Anthropic 口径合成总量）。 */
export function totalInputTokens(usage) {
  if (!usage || typeof usage !== "object") return 0;
  return num(usage.input_tokens) + num(usage.cache_read_input_tokens) + num(usage.cache_creation_input_tokens);
}

/** 命中率（%），分母为输入总量；无输入时返回 null，避免除零与「0%」误导。 */
export function cacheHitRate(promptTokens, cachedTokens) {
  const prompt = num(promptTokens);
  const cached = num(cachedTokens);
  if (prompt <= 0) return null;
  return (cached / prompt) * 100;
}
