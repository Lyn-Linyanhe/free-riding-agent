import { readAccounts, writeAccounts, updateAccountLocked, keyringKey, openOAuth, applyRefreshResult } from "../../accounts/store.js";
import { providerMeta } from "../../accounts/providers.js";
import { refreshToken, refreshMeta } from "../../accounts/refresh.js";
import { isTokenExpired } from "../../accounts/selection.js";
import {
  checkinCn,
  claimCompensationCn,
  probeIntl,
  minimaxSignin,
  xiaohuanxiongCheckinTask,
  xiaohuanxiongDesktopRewardTask,
  loomyCheckinTask,
  officeAceCheckinTask,
  officeAceTrialTask,
  traeCheckinTask,
  qoderTasks,
  zcodeClaimTask,
  dumateCheckinTask,
  doubaoWorkCheckinTask,
  doubaoWorkAutoTasksTask,
  teleagentCheckinTask,
  autoclawCheckinTask,
  kukuCheckinTask,
  codeartsCheckinTask,
} from "../../accounts/tasks.js";
import { catpawTasks } from "../../accounts/login-flows.js";
import { logInfo, logWarn } from "../../gateway/logbuf.js";
import { appendTaskLog } from "../../gateway/task-log.js";
import { readConfig } from "../../config/settings-store.js";
import { readSchedulerState, markTaskRun } from "../../store/task-scheduler-store.js";
import { readWorkbuddyTravelState, updateWorkbuddyTravelAccount } from "../../store/workbuddy-travel-scheduler-store.js";
import {
  readStepcodeEggsState,
  updateStepcodeEggsAccount,
  updateStepcodeEggsAccountLocked,
} from "../../store/stepcode-eggs-scheduler-store.js";
import { loginFetchByRelayId, runWithLoginFetch } from "../../net/login-scope.js";
import {
  TASK_DEFINITIONS,
  defaultTaskTimes,
  isLegacyDefaultTime,
  normalizeTaskTime,
  timeToMinutes,
} from "./task-definitions.js";
// ★ 默认时刻常量来自 settings-service（它拥有这个配置项）。
//   这里静态 import 会让 settings-service 整个模块（含 panel-auth-service / rtk/*）
//   在调度器加载时就被拉起 —— 那是既有的事实（本文件早已依赖它），
//   而 runModelRefreshAutoTick 里的 `import("./settings-service.js")` 只是模块缓存命中。
//   已验证：settings-service 的依赖链不引用 tasks-service，无循环依赖。
import { DEFAULT_MODEL_REFRESH_TIME } from "./settings-service.js";

/**
 * 账号任务服务：按 provider family/channel 分派签到、领取、活跃会话。
 * 任务结果写入 account.lastTasks，供 UI 展示；串行执行，避免同时打上游。
 */

let running = false;

/** 统一任务结果里的积分字段，并把积分补进消息（账号卡/控制台共用）。 */
export function normalizeTaskResult(value) {
  const rawPoints = Number(value?.points ?? value?.rewardPoints ?? value?.reward_points);
  const points = Number.isFinite(rawPoints) && rawPoints > 0 ? rawPoints : null;
  let message = value?.message || value?.status || "";
  if (points != null && !/积分/.test(message)) message = `${message} +${points} 积分`;
  if (points != null && value && typeof value === "object") value.message = message;
  return { value, points, message };
}

/**
 * 续期结果 → 落盘补丁 + 本次该用的 token（P2-3 的单一实现点）。
 *
 * ── 为什么抽这个函数（2026-12-04 审查 P2-3）
 *   `ensureToken` 与 `renewAccountToken` 各写一遍同样的「applyRefreshResult 特效」，
 *   而两处都曾对「只带 metaPatch 的续期结果」提前 return（丢弃 metaPatch / 返回
 *   undefined token）。StepCode 的账号会话刷新正是这种形状。
 *   抽成一个函数后，两条消费路径共用同一判据：**metaPatch 永远落盘；
 *   没有新 accessToken 就沿用原 token**。
 *
 * 对其它渠道（续期结果都带 accessToken）返回值与旧行为逐字一致。
 */
async function applyRenewedCredential(target, refreshed, previousToken) {
  // 锁内合并：防止并发刷新把刚轮换出的一次性 refresh_token 覆盖回旧值
  await updateAccountLocked(target.id, (live) => {
    applyRefreshResult(live, refreshed);
    live.status = "valid";
    if (live.lastRefreshError) delete live.lastRefreshError;
    target.oauth = live.oauth;
    if (live.meta) target.meta = live.meta;
  });
  const token = refreshed.accessToken || previousToken || null;
  return { token, sessionOnly: Boolean(refreshed.metaPatch) && !refreshed.accessToken };
}

async function ensureToken(account, accounts) {
  const oauth = openOAuth(keyringKey(), account.oauth);
  if (isTokenExpired(account.oauth) && oauth.refreshToken) {
    const refreshed = await refreshToken(account.provider, oauth.refreshToken, undefined, refreshMeta(account, oauth.accessToken));
    if (refreshed) {
      const { token } = await applyRenewedCredential(account, refreshed, oauth.accessToken);
      return token;
    }
  }
  return oauth.accessToken;
}

/** 行为测试入口：直接跑「续期结果落盘 + 返回 token」的单一实现点（NODE_ENV=test 才暴露）。 */
export async function __applyRenewedCredentialForTest(account, refreshed) {
  if (process.env.NODE_ENV !== "test") throw new Error("__applyRenewedCredentialForTest 仅在 NODE_ENV=test 下可用");
  const oauth = openOAuth(keyringKey(), account.oauth);
  return applyRenewedCredential(account, refreshed, oauth.accessToken);
}

function workbuddyUid(token, meta = {}) {
  const direct = String(meta.uid || meta.userId || "");
  if (direct) return direct;
  try {
    const part = String(token).split(".")[1];
    if (!part) return "";
    const claims = JSON.parse(Buffer.from(part.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"));
    return String(claims.sub || claims.uid || claims.user_id || "");
  } catch {
    return "";
  }
}

export async function runTasksForAccount(account, options = {}) {
  const fetchFn = await loginFetchByRelayId(account.relayId);
  return runWithLoginFetch(fetchFn, () => runTasksForAccountScoped(account, options), account.relayId || null);
}

async function runTasksForAccountScoped(account, { tasks = null, trigger = "manual", limits = null, mode = "claim" } = {}) {
  const meta = providerMeta(account.provider);
  const family = meta?.family;
  const wanted = tasks ? new Set(tasks) : null;
  const result = { accountId: account.id, provider: account.provider, tasks: {} };
  const label = account.label || "";

  const logTask = (task, status, message, latencyMs, error = "", points = null) =>
    appendTaskLog({
      trigger,
      accountId: account.id,
      provider: account.provider,
      family,
      label,
      task,
      status,
      message,
      latencyMs,
      error,
      points,
    });

  /**
   * 任务失败时判断「是不是登录态失效」，是就自动续期并重试一次。
   *
   * ── 为什么要这样（2026-11-05）────────────────────────────────
   * 用户反馈「AutoClaw 又不自动续签，每次都需要手动刷新」。
   *
   * 实测数据：3 个 autoclaw 账号签到全部返回 `AutoClaw Invalid token`，
   * 但用各自的 refresh_token 调续期接口**三个全部成功**。也就是说续期能力
   * 一直是好的，只是**从没被触发**。
   *
   * 根因：任务链路的 runTask 只把失败原样记进日志，完全没有
   * `credential_invalid` 分支。续期只在两条路径上发生：
   *   1. 选号时判断 token 临期（isTokenExpired）——但账号本地 expiresAt
   *      记的是 28 天后，上游却提前作废了，本地判断「还很有效」
   *   2. 用户手动点刷新
   * 所以「每天自动签到」在 token 被上游提前作废后必然一直失败，
   * 直到用户手动刷一次。这不是「没做自动续期」，是「没接上」。
   *
   * 判据用三种形态，覆盖各渠道的不同表达：
   *   · 返回值 status === "credential_invalid"（任务自己判定）
   *   · 抛出的错误 code === "credential_invalid"（AutoclawAuthError 等）
   *   · 文案含登录态失效关键词（上游只给一句话、没给结构化码时兜底）
   */
  const looksLikeAuthLost = (value, err) => {
    if (err?.code === "credential_invalid") return true;
    if (value?.status === "credential_invalid") return true;
    const text = String(value?.message || err?.message || "");
    // 注意 (?!时间)：上游也会说「token 过期时间还有 3 天」这种正常文案，
    // 不能当成失效。失效的措辞通常是「token 已过期 / token 过期了 / ...失效」。
    return /invalid token|登录态已失效|登录已失效|登录已过期|token\s*(已)?过期(?!时间)|unauthorized|请重新登录/i.test(text);
  };

  /**
   * 本次任务执行内是否已经续期过。
   *
   * 一个账号可能挂多个任务（如 codebuddy 的 checkin + compensation）。
   * 若每个任务失败都各续一次：①重复打上游 ②部分渠道会**轮换 refresh_token**
   * （旧值作废），第二次拿快照里的旧 rt 去刷必然失败。
   * 所以按账号维度记住已续期的结果，后续任务直接复用。
   */
  let renewedCredential = null; // { accessToken } | null

  /** 用账号自己的 refresh_token 续期，成功则写回库并返回新 accessToken。 */
  const renewAccountToken = async (target) => {
    if (!target) return null;
    // 本账号本轮已续过期：直接复用，不重复打上游
    if (renewedCredential?.accessToken) return renewedCredential.accessToken;
    try {
      const oauth = openOAuth(keyringKey(), target.oauth) || {};
      // refreshMeta 会把明文 accessToken 带进续期材料（部分渠道靠它换新）
      const meta = { ...refreshMeta(target, oauth.accessToken), ...(target.meta || {}) };
      const next = await refreshToken(
        target.provider,
        oauth.refreshToken || null,
        undefined,
        meta,
      );
      if (!next) return null;
      // 锁内重读合并写回账号库：并发轮换下不覆盖刚换出的新 refresh_token。
      // P2-3：与 ensureToken 共用 applyRenewedCredential —— metaPatch 永远落盘；
      // 只带 metaPatch 的会话刷新没有新模型 key，返回**原 token**（不是 undefined）。
      const { token } = await applyRenewedCredential(target, next, oauth.accessToken);
      renewedCredential = { accessToken: token };
      logInfo("tasks", `任务前自动续期成功：${target.provider}/${target.label || target.id.slice(0, 8)}${next.accessToken ? "" : "（仅会话）"}`);
      return token;
    } catch (err) {
      logWarn("tasks", `任务前自动续期失败（${target.provider}）：${err?.message || err}`);
      return null;
    }
  };

  const runTask = async (task, fn) => {
    const startedAt = Date.now();
    /** 记一次结果并返回（成功/失败共用）。 */
    const settle = async (value) => {
      const status = value?.status || (value?.ok === false ? "failed" : "ok");
      const normalized = normalizeTaskResult(value);
      await logTask(task, status, normalized.message, Date.now() - startedAt, "", normalized.points);
      return value;
    };
    const failWith = async (message) => {
      await logTask(task, "failed", message, Date.now() - startedAt, message);
      return { status: "failed", message };
    };

    /**
     * 跑一次；若判定为登录态失效，自动续期后**再用新 token 重跑一次**。
     *
     * 重跑不需要改各任务的签名：任务函数通过闭包引用外层的 `token`，
     * 续期成功后我们把 `token` 重新赋值，它们自然拿到新的。
     * 每任务最多重跑一次（续期后仍失效就如实报错，避免打转）。
     */
    const runOnce = async () => {
      let value;
      try {
        value = await fn();
      } catch (err) {
        if (!looksLikeAuthLost(null, err)) throw err;
        // 抛错形态的登录态失效（AutoclawAuthError 等）
        const fresh = await renewAccountToken(target);
        if (!fresh) throw err;
        token = fresh;
        value = await fn();
        return { value, renewed: true };
      }
      if (!looksLikeAuthLost(value, null)) return { value, renewed: false };
      const fresh = await renewAccountToken(target);
      if (!fresh) return { value, renewed: false };
      token = fresh;
      return { value: await fn(), renewed: true };
    };

    try {
      const { value } = await runOnce();
      return await settle(value);
    } catch (err) {
      return await failWith(err?.message || String(err));
    }
  };

  const taskFamilies = new Set([
    "codebuddy",
    "catpaw",
    "minimax",
    "zcode",
    "xiaohuanxiong",
    "trae",
    "qoder",
    "dumate", "loomy", "officeace",
    "doubao",
    "teleagent",
    "autoclaw",
    "kuku",
    "codearts",
    // ★ 2026-11-22 修（审查 P0-1）：这里漏加 = lobsterai 的签到分支**永不可达**。
    //   本 Set 是门卫：不在其中的 family 直接 return「该 provider 暂无任务」，
    //   而下方的 `else if (family === "lobsterai")` 在门卫**之后**。
    //   ★ 这是「静态断言全绿、运行时死路」的典型：护栏只 grep
    //   `family === "lobsterai"` 这个字符串存在，分支不可达照样全绿。
    //   新增任何任务分支时，**必须同时把这个 family 加进本 Set**。
    "lobsterai",
    // ★ 2026-12-05 批 C：StepCode 额度活动（鸡蛋）。与 lobsterai 同理：
    //   漏加这一行 = 下方 `family === "stepcode"` 分支永不可达。
    "stepcode",
  ]);
  if (!taskFamilies.has(family)) {
    result.tasks.skipped = { status: "skipped", message: "该 provider 暂无任务" };
    await logTask("skipped", "skipped", result.tasks.skipped.message, 0);
    return result;
  }

  const accounts = await readAccounts();
  const target = accounts.find((a) => a.id === account.id);
  if (!target) {
    result.tasks.error = { status: "failed", message: "账号不存在" };
    await logTask("error", "failed", result.tasks.error.message, 0);
    return result;
  }
  // 用 let：登录态失效时会自动续期并把新 token 写回这里，
  // 后续任务通过闭包拿到的是最新值（见 runTask 的 autoRenewAndRetry）。
  let token = await ensureToken(target, accounts);
  if (!token) {
    result.tasks.error = { status: "failed", message: "凭据不可用" };
    await logTask("error", "failed", result.tasks.error.message, 0);
    return result;
  }

  if (family === "catpaw") {
    if (!wanted || wanted.has("catpaw")) {
      result.tasks.catpaw = await runTask("catpaw", () => catpawTasks(token));
    }
  } else if (family === "minimax") {
    if (!wanted || wanted.has("minimaxSignin")) {
      result.tasks.minimaxSignin = await runTask("minimaxSignin", () => minimaxSignin(token));
    }
  } else if (family === "zcode") {
    if (!wanted || wanted.has("zcodeClaim")) {
      result.tasks.zcodeClaim = await runTask("zcodeClaim", () => zcodeClaimTask(token, target.meta || {}));
    }
  } else if (family === "xiaohuanxiong") {
    if (!wanted || wanted.has("xhxCheckin")) {
      result.tasks.xhxCheckin = await runTask("xhxCheckin", () => xiaohuanxiongCheckinTask(token, target.meta || {}));
    }
    // 桌面端登录奖励：以前只在显式点名 xhxDesktopReward 时才跑（`wanted && …`），
    // 于是默认的每日任务是**从来不会去领**的 —— 这跟「桌面端首次登录会送」的
    // 实际机制对不上。领取动作本身只是带桌面 UA 请求一次 setting_info，
    // 成本极低且按天幂等，所以改为和签到一样默认执行。
    if (!wanted || wanted.has("xhxDesktopReward")) {
      result.tasks.xhxDesktopReward = await runTask("xhxDesktopReward", () => xiaohuanxiongDesktopRewardTask(token, target.meta || {}));
    }
  } else if (family === "loomy") {
    // Loomy 的「签到」= 每日首次登录刷新赠送积分（上游没有独立签到接口）。
    if (!wanted || wanted.has("loomyCheckin")) {
      result.tasks.loomyCheckin = await runTask("loomyCheckin", () =>
        loomyCheckinTask(token, target.meta || {})
      );
    }
  } else if (family === "officeace") {
    // 带上 accountId：401 自愈换新临时凭据后要写回这个账号，否则网关重启
    // 又拿旧的 securityToken 去打、立刻 401（表现为「用一段时间就到期」）。
    const oaMeta = { ...(target.meta || {}), accountId: account.id };
    if (!wanted || wanted.has("officeaceCheckin")) {
      result.tasks.officeaceCheckin = await runTask("officeaceCheckin", () =>
        officeAceCheckinTask(token, oaMeta)
      );
    }
    // 个人体验版（首次登录赠送）：客户端 ensureTrialActivated 的服务端等价动作。
    // 已开通时幂等返回 already，不会重复下单。
    if (!wanted || wanted.has("officeaceTrial")) {
      result.tasks.officeaceTrial = await runTask("officeaceTrial", () =>
        officeAceTrialTask(token, oaMeta)
      );
    }
  } else if (family === "trae") {
    if (!wanted || wanted.has("traeCheckin")) {
      result.tasks.traeCheckin = await runTask("traeCheckin", () => traeCheckinTask(token, target.meta || {}));
    }
  } else if (family === "qoder") {
    if (!wanted || wanted.has("qoderTasks")) {
      result.tasks.qoderTasks = await runTask("qoderTasks", () => qoderTasks(token, target.meta || {}));
    }
  } else if (family === "dumate") {
    if (!wanted || wanted.has("dumateCheckin")) {
      result.tasks.dumateCheckin = await runTask("dumateCheckin", () => dumateCheckinTask(token));
    }
  } else if (family === "doubao") {
    if (!wanted || wanted.has("doubaoWorkCheckin")) {
      result.tasks.doubaoWorkCheckin = await runTask("doubaoWorkCheckin", () =>
        doubaoWorkCheckinTask(token, target.meta || {})
      );
    }
    if (!wanted || wanted.has("doubaoWorkAutoTasks")) {
      result.tasks.doubaoWorkAutoTasks = await runTask("doubaoWorkAutoTasks", () =>
        doubaoWorkAutoTasksTask(token, target.meta || {})
      );
    }
  } else if (family === "autoclaw") {
    if (!wanted || wanted.has("autoclawCheckin")) {
      result.tasks.autoclawCheckin = await runTask("autoclawCheckin", () =>
        autoclawCheckinTask(target.provider, token, target.meta || {})
      );
    }
  } else if (family === "teleagent") {
    if (!wanted || wanted.has("teleagentCheckin")) {
      result.tasks.teleagentCheckin = await runTask("teleagentCheckin", () =>
        teleagentCheckinTask(token, target.meta || {})
      );
    }
  } else if (family === "kuku") {
    if (!wanted || wanted.has("kukuCheckin")) {
      // accountId：签到前的 STOKEN 自愈结果要写回账号（否则重启后每次签到都重换）
      result.tasks.kukuCheckin = await runTask("kukuCheckin", () =>
        kukuCheckinTask(token, { accountId: target.id })
      );
    }
  } else if (family === "lobsterai") {
    // ★ 2026-11-22 新增：LobsterAI 每日签到（三步链 slot → context → check_in）。
    //   结果状态要如实区分：claimed / already / inactive / failed ——
    //   「今天已领」与「真出错」不能混为一谈，否则排障时会误判。
    if (!wanted || wanted.has("lobsteraiCheckin")) {
      result.tasks.lobsteraiCheckin = await runTask("lobsteraiCheckin", async () => {
        const { claimLobsteraiCheckin } = await import("../../gateway/lobsterai.js");
        const { directFetch } = await import("../../net/direct-fetch.js");
        const out = await claimLobsteraiCheckin(token, directFetch);
        if (out.status === "failed") throw new Error(out.message || "签到失败");
        return {
          status: out.status,
          message: out.message,
          ...(out.credits !== undefined ? { points: out.credits } : {}),
        };
      });
    }
  } else if (family === "codearts") {
    if (!wanted || wanted.has("codeartsWelfare")) {
      result.tasks.codeartsWelfare = await runTask("codeartsWelfare", () =>
        codeartsCheckinTask(token, target.meta || {})
      );
    }
  } else if (family === "stepcode") {
    /**
     * ★ 2026-12-05 批 C：StepCode 额度活动（「鸡蛋」）领取。
     *
     * ★ 必须放在 `else if (meta.channel === "cn")` 这条 **CodeBuddy 兜底分支之前**：
     *   stepcode-cn 的 meta.channel 也是 "cn"，放到之后会用 stepcode 的模型 key
     *   去跑 CodeBuddy 的 checkinCn —— 静默的错渠道请求（批 C 的 C-M2 变异就是
     *   靠这一点变红的）。
     *
     * 结果状态如实透传：failed 抛错让 runTask 记失败；claimed 的 points 由
     * normalizeTaskResult 拼成「+N 积分」。
     */
    if (!wanted || wanted.has("stepcodeEggs")) {
      result.tasks.stepcodeEggs = await runTask("stepcodeEggs", async () => {
        const { claimStepcodeEggs } = await import("../../gateway/stepcode.js");
        const { directFetch } = await import("../../net/direct-fetch.js");
        const { mergeAccountMetaFields } = await import("../../accounts/store.js");
        /**
         * ★ 第三轮（复审 P2-C）：每日排班与手动「立即执行」的领取尝试也进入
         *   同一份小时计数（reserve / settle）。口径：
         *     · 每日排班：受小时上限约束 —— 额度用尽则不跑（wait 文案）；
         *     · 手动触发：计入小时计数但**不被上限拦截** —— 用户明确点了就给
         *       一个小保底额度，仍受 claimStepcodeEggs 的 maxAttempts 约束。
         *   盯守（tick）触发的调用已由调用方预留（limits 存在），这里不重复预留。
         */
        let branchLimits = limits && typeof limits === "object" ? limits : null;
        let reservation = null;
        if (!branchLimits) {
          const hourKeyNow = stepcodeEggsHourKey(new Date());
          // ★ 第四轮（复审 P2-4）：按**本轮实际需要**预留（单轮默认 12 次领取 / 6 次查询），
          //   不占整小时剩余额度 —— 否则每日跑期间（最长 90s）同账号到点的场次抢领会读到
          //   「已到上限」被跳过。额度用尽仍返回 wait（口径不变，见下一行的判定）。
          const reservedAttempts = await reserveStepcodeEggsCounters(
            target.id, hourKeyNow, "attempts", STEPCODE_EGGS_SINGLE_RUN_ATTEMPTS,
          );
          if (reservedAttempts <= 0 && trigger !== "manual") {
            return {
              status: "wait",
              message: `本小时领取尝试已达上限（${STEPCODE_EGGS_ATTEMPTS_PER_HOUR} 次），下个整点恢复`,
            };
          }
          const effectiveAttempts = reservedAttempts > 0 ? reservedAttempts : STEPCODE_EGGS_MANUAL_FLOOR_ATTEMPTS;
          const reservedQueries = await reserveStepcodeEggsCounters(
            target.id, hourKeyNow, "queries", STEPCODE_EGGS_SINGLE_RUN_QUERIES,
          );
          const effectiveQueries = reservedQueries > 0 ? reservedQueries : STEPCODE_EGGS_MANUAL_FLOOR_ATTEMPTS;
          reservation = {
            hourKey: hourKeyNow,
            attempts: reservedAttempts,
            queries: reservedQueries,
          };
          branchLimits = { maxAttempts: effectiveAttempts, maxQueries: effectiveQueries };
        }
        let out;
        try {
          out = await claimStepcodeEggs({
            providerId: target.provider,
            // 用**最新**账号记录（续期刚落盘的 meta.oasis 才可见）
            account: (await readAccounts()).find((a) => a.id === target.id) || target,
            token,
            // directFetch 在本任务已处于登录作用域内（runTasksForAccount 包了
            // runWithLoginFetch），会自动按账号 relayId 出网（与 lobsterai 同款）。
            fetchFn: directFetch,
            // 生产手动 / 每日任务由 runAllTasks 传 "claim"；盯守例行检查传 "check"（P0-1）
            mode,
            limits: branchLimits,
            persist: (patch) => mergeAccountMetaFields(target.id, patch),
          });
        } finally {
          if (reservation) {
            // 按真实请求数结算（多退少补）；异常路径按 0 退
            await settleStepcodeEggsCounters(
              target.id, reservation.hourKey, "attempts", reservation.attempts,
              Number(out?.details?.attempts) || 0,
            ).catch(() => {});
            await settleStepcodeEggsCounters(
              target.id, reservation.hourKey, "queries", reservation.queries,
              Number(out?.details?.queries) || 0,
            ).catch(() => {});
          }
        }
        if (out.status === "failed") throw new Error(out.message || "活动额度领取失败");
        return {
          status: out.status,
          message: out.message,
          ...(out.points !== undefined ? { points: out.points } : {}),
          ...(out.details ? { details: out.details } : {}),
        };
      });
    }
  } else if (meta.channel === "cn") {
    if (!wanted || wanted.has("checkin")) {
      result.tasks.checkin = await runTask("checkin", () => checkinCn(token));
    }
    if (!wanted || wanted.has("compensation")) {
      result.tasks.compensation = await runTask("compensation", () => claimCompensationCn(token));
    }
    // ── 成长任务 / 猫猫旅行 / 开盒 也默认执行 ────────────────────
    // 用户反馈（2026-11）：「任务按钮只触发签到，其他不触发，正常应顺序触发全部」。
    //
    // 根因：这三个原来写的是 `if (wanted && wanted.has(...))` —— 只有调用方
    // **显式点名**才跑。而前端「立即执行」只传 `{ providers: [...] }`、不传 tasks，
    // 于是 wanted = null，三个任务全部被跳过，只跑了 checkin + compensation。
    // 定时调度同理（runAllTasks 不带 tasks）。
    //
    // 改成与上面两个一致：`!wanted || wanted.has(...)`。语义变为
    //   · 不点名（null）→ 全跑（手动「立即执行」与每日调度都属于这种情况）
    //   · 点名时 → 只跑被点到的
    // 三个任务内部本来就有幂等与前置检查（缺 uid 会 skipped、奖励已领会 no-op、
    // 旅行按上游到家时间判定），全跑不会造成重复领取。
    if (!wanted || wanted.has("workbuddyGrowth")) {
      result.tasks.workbuddyGrowth = await runTask("workbuddyGrowth", async () => {
        const { runWorkbuddyGrowth } = await import("../../gateway/workbuddy-growth.js");
        // uid 是事件里的 userId。账号 meta 里通常没有它 —— 实测它在 accessToken
        // 的 JWT `sub` 里（形如 uuid），meta 有就优先用 meta。
        let uid = String((target.meta && (target.meta.uid || target.meta.userId)) || "");
        if (!uid) {
          try {
            const part = String(token).split(".")[1];
            if (part) {
              const claims = JSON.parse(
                Buffer.from(part.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8")
              );
              uid = String(claims.sub || claims.uid || claims.user_id || "");
            }
          } catch {
            uid = "";
          }
        }
        if (!uid) return { status: "skipped", message: "账号缺少 uid（JWT sub），无法构造事件身份" };
        const r = await runWorkbuddyGrowth(token, uid, {
          // 昵称/登录域进事件指纹
          nick: String((target.meta && (target.meta.nickname || target.meta.name)) || target.label || ""),
          domain: String((target.meta && target.meta.domain) || "copilot.tencent.com"),
        // 已完成奖励先补领；其余已映射任务全部按 accept→完成→claim 跑完。
        // 仅未知动态专家保留单轮 5 个硬顶，不再用 maxTasks=12 截断任务列表。
        });
        return {
          status: r.claimed > 0 ? "claimed" : "no-op",
          message: `候选 ${r.candidates} 个，领到 ${r.claimed} 个（+${r.credit} credit / +${r.energy} energy）`,
          points: r.credit || null,
          details: r.details,
        };
      });
    }
    if (!wanted || wanted.has("workbuddyTravel")) {
      result.tasks.workbuddyTravel = await runTask("workbuddyTravel", async () => {
        const { runWorkbuddyTravel } = await import("../../gateway/workbuddy-buddy.js");
        const uid = workbuddyUid(token, target.meta || {});
        if (!uid) return { status: "skipped", message: "账号缺少 uid（JWT sub），无法派出猫猫" };
        const r = await runWorkbuddyTravel(token, uid, {
          nick: String((target.meta && (target.meta.nickname || target.meta.name)) || target.label || ""),
          domain: String((target.meta && target.meta.domain) || "copilot.tencent.com"),
        });
        return { status: r.outcome, message: r.message, points: r.credit || null, details: r };
      });
    }
    if (!wanted || wanted.has("workbuddyGacha")) {
      result.tasks.workbuddyGacha = await runTask("workbuddyGacha", async () => {
        const { runWorkbuddyGacha } = await import("../../gateway/workbuddy-buddy.js");
        const uid = workbuddyUid(token, target.meta || {});
        if (!uid) return { status: "skipped", message: "账号缺少 uid（JWT sub），无法开盒" };
        const r = await runWorkbuddyGacha(token, uid, {
          nick: String((target.meta && (target.meta.nickname || target.meta.name)) || target.label || ""),
          domain: String((target.meta && target.meta.domain) || "copilot.tencent.com"),
        });
        return { status: r.outcome, message: r.message, points: r.credit || null, details: r };
      });
    }
  } else if (meta.channel === "intl") {
    if (!wanted || wanted.has("intlActive")) {
      result.tasks.intlActive = await runTask("intlActive", () => probeIntl(token, target.meta || {}));
    }
  }

  await updateAccountLocked(account.id, (stored) => {
    // 顺序必须「旧值在前、新值在后」：原实现把 checkedAt 放在展开旧 lastTasks 之前，
    // 旧记录里的 checkedAt 会把刚写的时间覆盖回去，于是账号页永远显示第一次任务的时间
    // （线上实测：任务天天跑成功，UI 一直停在 10-18，用户据此以为签到没生效）。
    stored.lastTasks = {
      ...(stored.lastTasks || {}),
      ...result.tasks,
      checkedAt: new Date().toISOString(),
    };
  });
  return result;
}

export async function runAllTasks({
  accountId = null,
  tasks = null,
  providers = null,
  trigger = "manual",
  limits = null,
  mode = "claim",
} = {}) {
  if (running) {
    const err = new Error("任务正在执行中");
    err.code = "task_busy";
    throw err;
  }
  running = true;
  try {
    const accounts = await readAccounts();
    const selected = accounts.filter((account) => {
      if (accountId && account.id !== accountId) return false;
      if (providers && !providers.includes(account.provider)) return false;
      return true;
    });
    const results = [];
    for (const account of selected) {
      try {
        results.push(await runTasksForAccount(account, { tasks, trigger, limits, mode }));
      } catch (err) {
        results.push({ accountId: account.id, provider: account.provider, error: err.message || String(err) });
      }
    }
    logInfo("tasks", `任务执行完成：${results.length} 个账号`);
    return results;
  } finally {
    running = false;
  }
}

export async function taskStatus() {
  const accounts = await readAccounts();
  return accounts.map((account) => ({
    id: account.id,
    provider: account.provider,
    label: account.label || "",
    lastTasks: account.lastTasks || null,
  }));
}

/** 当前自动任务计划：包含开关、每日时间与最近一次执行日期。 */
export async function getTaskSchedule() {
  const [config, state] = await Promise.all([readConfig(), readSchedulerState()]);
  const auto = config.autoTasks || {};
  const configuredTimes = config.autoTaskTimes || {};
  const defaults = defaultTaskTimes();
  // hidden 任务（渠道未充分测试）不展示；已存配置仍会被调度器正常执行
  //
  // ── 排序：按渠道家族分组，组内按执行时间 ────────────────────────
  // 用户反复要求「同一个渠道的排一起」，此前一直没做对：
  //   · 直接返回 TASK_DEFINITIONS 原序 —— 顺序取决于数组怎么写，
  //     task-definitions.js 里 CodeBuddy 的 7 个任务被拆在首尾
  //     （签到/补偿/活跃在开头，成长任务/猫猫旅行/Buddy 开盒在末尾），
  //     页面上就分成两段，中间夹着别的渠道。
  //   · 只按 label 排 —— 任务名的中文排序会打乱分组，
  //     「CodeBuddy CN 每日签到」和「CodeBuddy CN 成长任务」之间仍会插进别家。
  //
  // 现在用后端本来就下发的 family 字段分组（task-definitions.js 每条都带），
  // 组内按时间升序；arrivalDriven 的任务没有固定时间，排到组末。
  return TASK_DEFINITIONS.filter((task) => !task.hidden)
    .map((task) => ({
      key: task.key,
      label: task.label,
      providers: task.providers,
      // family 供前端分组展示与排序；缺失时回落首个 provider
      family: task.family || task.providers?.[0] || "",
      familyLabel: task.familyLabel || "",
      enabled: auto[task.key] === true,
      time: task.arrivalDriven ? null : resolveTaskTime(task.key, configuredTimes[task.key], defaults),
      ...(task.arrivalDriven ? { arrivalDriven: true } : {}),
      lastRun: state.runs[task.key] || null,
    }))
    .sort(compareScheduledTasks);
}

/**
 * 任务计划排序：渠道家族 → 执行时间 → 名称。
 *
 * 三级比较保证结果稳定：同 family 的任务必然连续，不会因为排序不稳定而跳动。
 * arrivalDriven 的任务没有固定执行时间（等上游返回），排到所属渠道的最后。
 */
function compareScheduledTasks(a, b) {
  const fa = String(a.family || "");
  const fb = String(b.family || "");
  if (fa !== fb) return fa.localeCompare(fb);

  const ta = a.arrivalDriven ? "99:99" : String(a.time || "99:99");
  const tb = b.arrivalDriven ? "99:99" : String(b.time || "99:99");
  if (ta !== tb) return ta.localeCompare(tb);

  return String(a.label || a.key).localeCompare(String(b.label || b.key), "zh-Hans-CN");
}

/**
 * 解析某个任务的实际执行时间。
 *
 * 必须和设置页 getSettings() 用同一套迁移规则：库里存着旧默认值（08:00 起）时视为
 * 「用户没改过」，改用新默认（00:10 起）。原实现只有 getSettings 走了迁移，
 * 调度器直接读原始配置——于是界面显示 00:10、实际 08:10 才跑，两边长期不一致
 * （线上实测：用户按 00:10 设了「凌晨开始」，实际每天早上八点才签到）。
 */
function resolveTaskTime(key, configured, defaults) {
  const time = normalizeTaskTime(configured);
  if (!time) return defaults[key];
  if (isLegacyDefaultTime(key, time)) return defaults[key];
  return time;
}

/**
 * 计划任务按「业务时区」判定，而不是服务器本地时区。
 *
 * 为什么必须这样：云服务器默认是 UTC。此前用 `getHours()` 取服务器本地时间，
 * 于是配置里的 00:10 实际在 UTC 00:10 触发 —— 对应北京时间 08:10，
 * 用户看到的就是「明明设成凌晨，却还是早上八点跑」。
 *
 * 默认按 Asia/Shanghai（用户配置时的心智时区），可用环境变量
 * TASK_TIMEZONE 覆盖（例：部署在 UTC 服务器但希望按 JST 跑）。
 */
const SCHEDULE_TIMEZONE = process.env.TASK_TIMEZONE || "Asia/Shanghai";

/** 取指定时区下的 { dateKey, minutes }。 */
export function scheduleClock(date = new Date(), timeZone = SCHEDULE_TIMEZONE) {
  let parts;
  try {
    parts = new Intl.DateTimeFormat("en-CA", {
      timeZone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    }).formatToParts(date);
  } catch {
    // 非法时区名：退回服务器本地时间，保证调度不至于完全停止
    const pad = (v) => String(v).padStart(2, "0");
    return {
      dateKey: `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`,
      minutes: date.getHours() * 60 + date.getMinutes(),
    };
  }
  const get = (type) => parts.find((p) => p.type === type)?.value || "00";
  // Intl 在部分环境把 24 点表示为 "24"，归一到 0
  const hour = Number(get("hour")) % 24;
  return {
    dateKey: `${get("year")}-${get("month")}-${get("day")}`,
    minutes: hour * 60 + Number(get("minute")),
  };
}

function localDateString(date = new Date()) {
  return scheduleClock(date).dateKey;
}

const TRAVEL_RETRY_MS = 10 * 60_000;

/* ════════════════════════════════════════════════════════════════════════
 * StepCode 额度活动（鸡蛋）· 场次盯守（arrival-driven）
 *
 * 活动是限量、按场次放量（SOLD_OUT_WAIT + next_slot_at），每分钟的调度粒度
 * 不够 —— 仿 runWorkbuddyTravelAutoTick 用精确 setTimeout 在开抢时刻触发。
 *
 * ── 硬上限（每账号；活动接口有限频 CODE_TOO_MANY=5，乱打会被风控）
 *   · 状态查询 ≤ 6 次/小时（GetCreditCampaigns + ListMyCreditGrants 合计）
 *   · 领取尝试 ≤ 40 次/小时（含抢领循环：触发前把**剩余额度**作为 limits 下传，
 *     循环里的每次真实 Claim 都由 claimStepcodeEggs 的 fetch 计数器回报）
 *   · 同一账号同时只有一个抢领在进行（inFlight Set）
 *   · 所有定时器登记在模块级 Map；`stopStepcodeEggsScheduler()`（已接进进程关停）
 *     全部 clearTimeout 并清 inFlight
 *   · 计数在**发请求前预留**、结束后按真实用量结算（多退少补）
 * ── 不阻塞 tick：网络工作全部在后台跑，tick 只做状态计算与挂定时器
 * ════════════════════════════════════════════════════════════════════════ */

/** 每账号每小时的硬上限（任务书 §3.5）。 */
const STEPCODE_EGGS_QUERIES_PER_HOUR = 6;
const STEPCODE_EGGS_ATTEMPTS_PER_HOUR = 40;

/** 例行检查的节流：距上次查询 ≥ 10 分钟。 */
const STEPCODE_EGGS_QUERY_INTERVAL_MS = 10 * 60_000;

/** 提前挂定时器的窗口：nextAt 落在 now+65 秒内才挂精确定时器（一个 tick 的余量）。 */
const STEPCODE_EGGS_LOOKAHEAD_MS = 65_000;

/** nextAt 过期超过 2 分钟才算「该补一次检查」（否则继续等场次）。 */
const STEPCODE_EGGS_OVERDUE_MS = 2 * 60_000;

/** 领取失败 / WAIT 后的重查间隔；上游没给 next_slot_at 时也用这个。 */
const STEPCODE_EGGS_RETRY_MS = 10 * 60_000;

/** 活动已结束或暂无活动时的低频巡检间隔（1 小时）：既不触发风控，也能抓到当天突袭新批次。 */
const STEPCODE_EGGS_IDLE_RECHECK_MS = 60 * 60_000;

/** 手动「立即执行」在上限用尽时的保底领取尝试数（用户明确点了，仍受 maxAttempts 约束）。 */
const STEPCODE_EGGS_MANUAL_FLOOR_ATTEMPTS = 4;

/** 单轮（每日排班 / 手动）按需预留的领取与查询额度（与 gateway 的默认上限对齐）。 */
const STEPCODE_EGGS_SINGLE_RUN_ATTEMPTS = 12;
/** 单轮查询预留：低于整小时上限（6），否则每日跑在途时 tick 会读到 capped、场次定时器不挂 */
const STEPCODE_EGGS_SINGLE_RUN_QUERIES = 3;

/** 盯守覆盖的渠道（与 TASK_DEFINITIONS.stepcodeEggs.providers 一致）。 */
const STEPCODE_EGGS_PROVIDERS = new Set(["stepcode-cn", "stepcode-intl"]);

/**
 * 模块级定时器登记：accountId → setTimeout 句柄。
 * 句柄全部 `unref()`（不吊住进程）；`stopStepcodeEggsScheduler()` 全部清掉。
 */
const stepcodeEggsTimers = new Map();

/** 同一账号同时只有一个抢领 / 检查在进行。 */
const stepcodeEggsInFlight = new Set();

/** 测试用的注入点：{ setTimeout, clearTimeout }（生产用全局定时器）。 */
let stepcodeEggsTimersImpl = null;

/** 仅供测试：注入定时器实现（不传则还原为全局）。 */
export function __setStepcodeEggsTimersForTest(impl) {
  if (process.env.NODE_ENV !== "test") throw new Error("__setStepcodeEggsTimersForTest 仅在 NODE_ENV=test 下可用");
  stepcodeEggsTimersImpl = impl || null;
}

/** 当前登记的定时器数量（测试断言「停止时全部被清」）。 */
export function stepcodeEggsPendingTimers() {
  return stepcodeEggsTimers.size;
}

/** 当前在途账号数量（测试断言关停时 inFlight 也被清）。 */
export function stepcodeEggsPendingInFlight() {
  return stepcodeEggsInFlight.size;
}

/**
 * 停掉全部盯守定时器（**已注册进进程关停路径**，见 cli/serve.js 的
 * SHUTDOWN_FLUSHERS；测试收尾也直接调用）。
 *
 * 同时清 inFlight：否则同进程内被硬切掉的账号会被永久判「在途」。
 */
export function stopStepcodeEggsScheduler() {
  for (const timer of stepcodeEggsTimers.values()) {
    try {
      (stepcodeEggsTimersImpl?.clearTimeout || clearTimeout)(timer);
    } catch {
      // 已触发 / 已清理的句柄再清一次不报错
    }
  }
  stepcodeEggsTimers.clear();
  stepcodeEggsInFlight.clear();
}

/** 取定时器实现（测试注入优先）。 */
function eggTimers() {
  return {
    setTimeout: stepcodeEggsTimersImpl?.setTimeout || setTimeout,
    clearTimeout: stepcodeEggsTimersImpl?.clearTimeout || clearTimeout,
  };
}

/** 当前小时窗口键（按 SCHEDULE_TIMEZONE 与既有调度一致）：<dateKey>T<HH>。 */
function stepcodeEggsHourKey(now) {
  const clock = scheduleClock(now);
  const hour = Math.floor(clock.minutes / 60);
  return `${clock.dateKey}T${String(hour).padStart(2, "0")}`;
}

/** 当前小时计数（跨小时自动归零）。 */
function stepcodeEggsHourCounters(state, hourKey) {
  const row = state || {};
  return {
    queries: row.countersHourKey === hourKey ? Number(row.queriesThisHour) || 0 : 0,
    attempts: row.countersHourKey === hourKey ? Number(row.attemptsThisHour) || 0 : 0,
  };
}

/**
 * 预留式扣减：发请求**之前**先占额度，结束后按真实用量结算（多退少补）。
 *
 * 为什么必须预留：`bumpStepcodeEggsCounters` 是锁内加法，但「先读剩余再决定
 * 打几次」的窗口在锁外 —— 两个并发路径（定时器抢领 + tick 检查）会同时看到
 * 同一份剩余额度，各自打满上限。这里先原子地占用（`reserve`），再由
 * `settleStepcodeEggsCounters` 用真实请求数替换预留值。
 *
 * @returns {Promise<number>} 实际预留到的数量（受剩余额度封顶）
 */
export async function reserveStepcodeEggsCounters(accountId, hourKey, kind, want) {
  const { quota, used } = await updateStepcodeEggsCountersLocked(accountId, hourKey, (row, hourCounters) => {
    const cap = kind === "attempts" ? STEPCODE_EGGS_ATTEMPTS_PER_HOUR : STEPCODE_EGGS_QUERIES_PER_HOUR;
    const remaining = Math.max(0, cap - hourCounters[kind]);
    const granted = Math.min(Math.max(0, Number(want) || 0), remaining);
    return {
      next: { [kind]: granted },
      quota: granted,
      used: hourCounters[kind],
    };
  });
  void used;
  return quota;
}

/**
 * 结算：把「预留值」替换成「真实用量」（多退少补）。
 * 真实用量 < 预留 → 退回差额；真实用量 > 预留（理论上不会，保留防御）→ 补扣。
 */
export async function settleStepcodeEggsCounters(accountId, hourKey, kind, reserved, actual) {
  const real = Math.max(0, Number(actual) || 0);
  const delta = real - Math.max(0, Number(reserved) || 0);
  if (delta === 0) return;
  await updateStepcodeEggsCountersLocked(accountId, hourKey, (row, hourCounters) => {
    const current = hourCounters[kind];
    // ★ 第三轮（复审 P2-C）：**不**把结算 clamp 到上限 —— 上限只由「预留」保证；
    //   手动保底额度允许超过上限继续累加真实用量（用户明确点了，仍受 maxAttempts 约束）。
    const next = Math.max(0, current + delta);
    return { next: { [kind]: next - current } };
  });
}

/** 锁内读—改—写计数（回调返回 { next: 增量, ...任意透传字段 }）。 */
async function updateStepcodeEggsCountersLocked(accountId, hourKey, mutate) {
  return updateStepcodeEggsAccountLocked(accountId, (row) => {
    const hourCounters = {
      queries: row.countersHourKey === hourKey ? Number(row.queriesThisHour) || 0 : 0,
      attempts: row.countersHourKey === hourKey ? Number(row.attemptsThisHour) || 0 : 0,
    };
    const outcome = mutate(row, hourCounters);
    const next = outcome?.next || {};
    return {
      patch: {
        countersHourKey: hourKey,
        queriesThisHour: Math.max(0, hourCounters.queries + (Number(next.queries) || 0)),
        attemptsThisHour: Math.max(0, hourCounters.attempts + (Number(next.attempts) || 0)),
      },
      result: outcome,
    };
  }).then((r) => r?.result || {});
}

/** 从真实任务结果里取 counts（claimStepcodeEggs 回填 details.attempts / details.queries）。 */
function stepcodeEggsRequestCounts(task) {
  const details = task?.details || {};
  const attempts = Number(details.attempts);
  const queries = Number(details.queries);
  return {
    attempts: Number.isFinite(attempts) && attempts >= 0 ? attempts : null,
    queries: Number.isFinite(queries) && queries >= 0 ? queries : null,
  };
}

/**
 * 一次完整触发（查询或抢领）；结果写状态 + account.lastTasks + appendTaskLog。
 *
 * 真实计数（P0-1）：`claimStepcodeEggs` 用 fetch 计数器回报**实际发出的**
 * GetCreditCampaigns / ClaimCreditCampaign / ListMyCreditGrants 次数，
 * 这里按它结算小时额度（预留值来自 reserveStepcodeEggsCounters）。
 *
 * @param {object} p
 * @param {object} p.account
 * @param {"check"|"claim"} p.mode
 * @param {number} p.nowMs 实际触发时刻
 * @param {Function} p.run  生产 = runAllTasks（测试可注入）
 * @param {object} [p.reserved] { attempts, queries } 预留额度
 */
async function stepcodeEggsRunOnce({ account, mode, nowMs, run, reserved = { attempts: 0, queries: 0 } }) {
  const hourKey = stepcodeEggsHourKey(new Date(nowMs));
  // ★ 第三轮（复审 P2-B）：inFlight 命中时**先退还预留**再返回 deferred。
  //   原实现直接 return，预留额度会虚占当小时（reserve 改成按需后必然显现）。
  const refund = async () => {
    await settleStepcodeEggsCounters(account.id, hourKey, "attempts", reserved.attempts, 0).catch(() => {});
    await settleStepcodeEggsCounters(account.id, hourKey, "queries", reserved.queries, 0).catch(() => {});
  };
  if (stepcodeEggsInFlight.has(account.id)) {
    await refund();
    return { status: "deferred", message: "该账号已有进行中的活动任务", nextAt: null, stoppedDate: null, reserved };
  }
  stepcodeEggsInFlight.add(account.id);
  const today = scheduleClock(new Date(nowMs)).dateKey;
  let settled = false;
  try {
    const results = await run({
      accountId: account.id,
      tasks: ["stepcodeEggs"],
      trigger: "scheduled",
      // P0-1：mode 真正打通（盯守的例行检查 = check，定时器抢领 = claim）
      mode,
      limits: {
        // 预留额度即本次允许的真实请求次数（含循环）
        maxAttempts: Math.max(1, reserved.attempts || 1),
        maxQueries: Math.max(1, reserved.queries || 1),
      },
    });
    const task = results?.[0]?.tasks?.stepcodeEggs;
    const status = String(task?.status || "failed");
    const message = String(task?.message || results?.[0]?.error || "活动任务未返回结果");
    const details = task?.details || {};

    // 按真实请求数结算（多退少补）。claimStepcodeEggs 没回填（老形状）时按 0 退。
    const counts = stepcodeEggsRequestCounts(task);
    await settleStepcodeEggsCounters(account.id, hourKey, "attempts", reserved.attempts, counts.attempts ?? 0);
    await settleStepcodeEggsCounters(account.id, hourKey, "queries", reserved.queries, counts.queries ?? 0);
    settled = true;

    // 时钟偏差：offset = serverTimeMs - 本地收到时刻；定时目标 = 上游 next_slot_at - offset。
    const serverTimeMs = Number(details.serverTime);
    const offsetMs = Number.isFinite(serverTimeMs) && serverTimeMs > 0 ? serverTimeMs - nowMs : 0;
    const serverNextSlotMs = Number(details.nextSlotAt);
    const nextAt = Number.isFinite(serverNextSlotMs) && serverNextSlotMs > 0
      ? serverNextSlotMs - offsetMs
      : null;

    let nextTarget = null;
    let stoppedDate = null;
    if (status === "claimed" || status === "already") {
      if (nextAt && nextAt > nowMs) {
        nextTarget = nextAt;
      } else {
        stoppedDate = today;
        nextTarget = null;
      }
    } else if (status === "wait") {
      // 限频（wait）按上游给的不过期时刻；没有就 10 分钟后再查
      nextTarget = nextAt && nextAt > nowMs ? nextAt : nowMs + STEPCODE_EGGS_RETRY_MS;
    } else if (status === "inactive" && /活动已结束|没有额度活动|暂无额度活动/.test(message)) {
      nextTarget = nowMs + STEPCODE_EGGS_IDLE_RECHECK_MS;
      stoppedDate = null;
    } else if (status === "inactive") {
      stoppedDate = today;
      nextTarget = null;
    } else {
      nextTarget = nowMs + STEPCODE_EGGS_RETRY_MS;
    }

    await updateStepcodeEggsAccount(account.id, {
      nextAt: nextTarget,
      ...(mode === "check" ? { lastQueryAt: nowMs } : {}),
      stoppedDate,
      lastMessage: message,
      lastStatus: status,
    });

    if (run !== runAllTasks || !task) {
      // 账号卡：沿用既有 lastTasks 的「旧值在前、新值在后」写法（锁内更新，避免覆盖并发续期）
      await updateAccountLocked(account.id, (stored) => {
        stored.lastTasks = {
          ...(stored.lastTasks || {}),
          stepcodeEggs: {
            status,
            message,
            ...(task?.points !== undefined ? { points: task.points } : {}),
            ...(task?.details ? { details: task.details } : {}),
          },
          checkedAt: new Date(nowMs).toISOString(),
        };
      });

      await appendTaskLog({
        trigger: "scheduled",
        accountId: account.id,
        provider: account.provider,
        family: "stepcode",
        label: account.label || "",
        task: "stepcodeEggs",
        status,
        message,
        points: task?.points ?? null,
      });
    }
    return { status, message, nextAt: nextTarget, stoppedDate, offsetMs, counts };
  } catch (err) {
    const message = err?.message || String(err);
    if (!settled) {
      // 异常路径：预留额度已经打出去了，按 0 退（真实请求数不可知时宁可多退）
      await settleStepcodeEggsCounters(account.id, hourKey, "attempts", reserved.attempts, 0).catch(() => {});
      await settleStepcodeEggsCounters(account.id, hourKey, "queries", reserved.queries, 0).catch(() => {});
    }
    if (err?.code === "task_busy") {
      return { status: "deferred", message, nextAt: nowMs + STEPCODE_EGGS_RETRY_MS };
    }
    // P2-1：落盘失败不许把异常再抛出去（tick 里另有 try/catch，这里是第一道）
    try {
      await updateStepcodeEggsAccount(account.id, {
        nextAt: nowMs + STEPCODE_EGGS_RETRY_MS,
        lastMessage: message,
        lastStatus: "failed",
      });
    } catch {
      // 存储坏掉 / 写盘失败：保留上一次状态，任务日志仍要记
    }
    try {
      await appendTaskLog({
        trigger: "scheduled",
        accountId: account.id,
        provider: account.provider,
        family: "stepcode",
        label: account.label || "",
        task: "stepcodeEggs",
        status: "failed",
        message,
        error: message,
      });
    } catch {
      // 日志失败同样不许掀 tick
    }
    return { status: "failed", message, nextAt: nowMs + STEPCODE_EGGS_RETRY_MS };
  } finally {
    stepcodeEggsInFlight.delete(account.id);
  }
}

/** 仅供测试：直接跑一次 runOnce（注入 run / 时间），用于验证 deferred 退预留等边界。 */
export async function __stepcodeEggsRunOnceForTest(params) {
  if (process.env.NODE_ENV !== "test") throw new Error("__stepcodeEggsRunOnceForTest 仅在 NODE_ENV=test 下可用");
  return stepcodeEggsRunOnce(params);
}

/** 后台任务登记（错误兜底用；不阻塞 tick）。 */
function launchStepcodeEggsBackground(promise, label) {
  const guarded = promise.catch((err) => {
    logWarn("tasks", `StepCode 盯守后台任务失败（${label}）：${err?.message || err}`);
  });
  // ★ 第三轮（复审 P1-A）：把每个后台 promise 登记到模块级 Set，供
  //   __stepcodeEggsDrainForTest() 等待「本次启动的全部后台任务结束并完成
  //   结算落盘」。测试不再靠轮询状态文件（那是负载下 rename EPERM 的脆弱面）。
  const handle = guarded.finally(() => {
    stepcodeEggsPendingTasks.delete(handle);
  });
  stepcodeEggsPendingTasks.add(handle);
  return handle;
}

/** 未完成的后台任务（drain 用）。 */
const stepcodeEggsPendingTasks = new Set();

/**
 * 仅供测试：等全部 stepcode 后台任务结束（含结算落盘）。
 *
 * 为什么需要：runStepcodeEggsAutoTick 的网络工作在后台跑，测试若轮询
 * 状态文件，就会同时依赖「写入成功」与「固定的 30 秒上限」—— 负载下
 * Windows rename 偶发 EPERM 会让状态写被 catch 吞掉，测试必然超时（复审 P1-A）。
 * 改为登记 promise 后，await drain() 直接给出「后台任务全部结束」的确定性信号。
 */
export async function __stepcodeEggsDrainForTest() {
  if (process.env.NODE_ENV !== "test") throw new Error("__stepcodeEggsDrainForTest 仅在 NODE_ENV=test 下可用");
  // 后台任务可能在 await 期间继续派生：循环到空集为止。
  for (;;) {
    if (stepcodeEggsPendingTasks.size === 0) {
      // 再让出一个宏任务，接住「刚被 launch 但尚未进 Set」的极端时序
      await new Promise((resolve) => {
        // ★ 第五轮：不要 unref —— drain 只让出一个宏任务，短命进程里 unref 会让
        //   「await drain()」以 unsettled top-level await 提前退出（与 P2-1 同型）。
        setTimeout(resolve, 0);
      });
      if (stepcodeEggsPendingTasks.size === 0) return;
      continue;
    }
    await Promise.allSettled([...stepcodeEggsPendingTasks]);
  }
}

/**
 * 场次盯守的每一轮（由 runSchedulerTick 每 60 秒调用一次）。
 *
 * ★ 不阻塞 tick（P1-1）：本函数只做**廉价的状态计算与挂定时器**；
 *   所有网络工作（例行检查、到点抢领）都交给后台任务（不 await），
 *   并带 inFlight 守卫、catch 住所有异常。
 *
 * 逻辑（任务书 §3.5）：
 *   1. nextAt 存在且落在 now+65 秒内、且该账号没有进行中的抢领 → 用精确 setTimeout
 *      （到 nextAt-now 毫秒，unref，不挂住进程）触发一次 claim 模式的领取。
 *   2. 否则 nextAt 为空或已过期 >2 分钟、且距 lastQueryAt ≥10 分钟 → 跑一次 check
 *      （CLAIMABLE 就领；WAIT 就记 nextAt；CLAIMED / ENDED 就写 stoppedDate）。
 *   3. 硬上限：查询 ≤6/小时、领取尝试 ≤40/小时；达到上限写 lastMessage 停到下一个小时。
 *   4. 时钟偏差：details.serverTime（毫秒）与本地收到时刻的差作为 offset。
 *
 * @param {Date} now
 * @param {{ run?: Function }} [deps] 测试注入：run = runAllTasks
 */
export async function runStepcodeEggsAutoTick(now = new Date(), { run = runAllTasks, clock = Date.now } = {}) {
  const [config, state, accounts] = await Promise.all([
    readConfig(),
    readStepcodeEggsState().catch(() => ({ accounts: {} })),
    readAccounts(),
  ]);
  if (config.autoTasks?.stepcodeEggs !== true) return [];
  const today = scheduleClock(now).dateKey;
  const nowMs = now.getTime();
  const hourKey = stepcodeEggsHourKey(now);
  const ran = [];

  const targets = accounts.filter((account) => {
    if (!STEPCODE_EGGS_PROVIDERS.has(account.provider)) return false;
    if (account.enabled === false) return false;
    const scheduled = state.accounts[account.id];
    return !(scheduled && scheduled.stoppedDate === today);
  });

  for (const account of targets) {
    const scheduled = state.accounts[account.id] || {};
    const counters = stepcodeEggsHourCounters(scheduled, hourKey);
    const nextAt = Number(scheduled.nextAt);
    const hasNextAt = Number.isFinite(nextAt) && nextAt > 0;

    // ── 0. 已达上限：写一条日志并停到下一个小时（不再发请求） ─────
    const queryCapped = counters.queries >= STEPCODE_EGGS_QUERIES_PER_HOUR;
    const attemptCapped = counters.attempts >= STEPCODE_EGGS_ATTEMPTS_PER_HOUR;
    if (queryCapped || attemptCapped) {
      const message = queryCapped
        ? `本小时活动查询已达上限（${STEPCODE_EGGS_QUERIES_PER_HOUR} 次），下个整点恢复`
        : `本小时领取尝试已达上限（${STEPCODE_EGGS_ATTEMPTS_PER_HOUR} 次），下个整点恢复`;
      if (scheduled.lastMessage !== message) {
        await updateStepcodeEggsAccount(account.id, { lastMessage: message, lastStatus: "capped" }).catch(() => {});
        await appendTaskLog({
          trigger: "scheduled",
          accountId: account.id,
          provider: account.provider,
          family: "stepcode",
          label: account.label || "",
          task: "stepcodeEggs",
          status: "capped",
          message,
        });
      }
      ran.push({ key: "stepcodeEggs", accountId: account.id, outcome: "capped" });
      continue;
    }

    // ── 1. 精确挂定时器（开抢时刻在 65 秒内） ─────────────────────
    if (hasNextAt && nextAt - nowMs <= STEPCODE_EGGS_LOOKAHEAD_MS && !stepcodeEggsTimers.has(account.id)) {
      if (stepcodeEggsInFlight.has(account.id)) {
        ran.push({ key: "stepcodeEggs", accountId: account.id, outcome: "in-flight" });
        continue;
      }
      const delay = Math.max(0, nextAt - nowMs);
      const timers = eggTimers();
      const handle = timers.setTimeout(() => {
        stepcodeEggsTimers.delete(account.id);
        // ★ 触发时用**实际时刻**（P2-9）：计划时刻与实际可能差数毫秒～数秒，
        //   计数的小时窗与 lastCheckedAt 都按实际时刻算。
        // 时钟可注入（测试确定性）：生产默认 Date.now —— 触发时刻就是实际时刻
        const firedAt = typeof clock === "function" ? clock() : Date.now();
        const hourKeyAtFire = stepcodeEggsHourKey(new Date(firedAt));
        launchStepcodeEggsBackground((async () => {
          const reserved = await reserveStepcodeEggsCounters(
            account.id,
            hourKeyAtFire,
            "attempts",
            STEPCODE_EGGS_ATTEMPTS_PER_HOUR,
          );
          if (reserved <= 0) {
            await updateStepcodeEggsAccount(account.id, {
              lastMessage: `本小时领取尝试已达上限（${STEPCODE_EGGS_ATTEMPTS_PER_HOUR} 次），下个整点恢复`,
              lastStatus: "capped",
            }).catch(() => {});
            return;
          }
          const reservedQueries = await reserveStepcodeEggsCounters(
            account.id,
            hourKeyAtFire,
            "queries",
            STEPCODE_EGGS_QUERIES_PER_HOUR,
          );
          await stepcodeEggsRunOnce({
            account,
            mode: "claim",
            nowMs: firedAt,
            run,
            reserved: { attempts: reserved, queries: Math.max(1, reservedQueries) },
          });
        })(), `claim ${account.id}`);
      }, delay);
      handle?.unref?.();
      stepcodeEggsTimers.set(account.id, handle);
      ran.push({ key: "stepcodeEggs", accountId: account.id, outcome: "timer", delayMs: delay });
      continue;
    }

    // ── 2. 例行检查（节流 10 分钟；nextAt 为空或过期 >2 分钟） ─────
    const lastQueryAt = Number(scheduled.lastQueryAt) || 0;
    const nextAtStale = !hasNextAt || nextAt <= nowMs - STEPCODE_EGGS_OVERDUE_MS;
    const queryDue = nextAtStale && nowMs - lastQueryAt >= STEPCODE_EGGS_QUERY_INTERVAL_MS;
    if (!queryDue) {
      ran.push({ key: "stepcodeEggs", accountId: account.id, outcome: "idle" });
      continue;
    }
    // ★ 网络工作放后台（不 await）：tick 必须尽快返回，不能拖住当日排班
    launchStepcodeEggsBackground((async () => {
      // ★ 第三轮（复审 P2-A）：例行检查按**实际需要**预留（1 查询 + 1 领取），
      //   不把整小时剩余额度占住 —— 否则同账号到点的场次抢领会读到 0 被跳过。
      const reservedQueries = await reserveStepcodeEggsCounters(account.id, hourKey, "queries", 1);
      if (reservedQueries <= 0) {
        await updateStepcodeEggsAccount(account.id, {
          lastMessage: `本小时活动查询已达上限（${STEPCODE_EGGS_QUERIES_PER_HOUR} 次），下个整点恢复`,
          lastStatus: "capped",
        }).catch(() => {});
        return;
      }
      const reservedAttempts = await reserveStepcodeEggsCounters(account.id, hourKey, "attempts", 1);
      await stepcodeEggsRunOnce({
        account,
        mode: "check",
        nowMs: typeof clock === "function" ? clock() : Date.now(),
        run,
        reserved: { attempts: Math.max(1, reservedAttempts), queries: reservedQueries },
      });
    })(), `check ${account.id}`);
    ran.push({ key: "stepcodeEggs", accountId: account.id, outcome: "check-started" });
  }
  return ran;
}

/** 当前小时窗口键（导出给测试核对触发时刻的归属窗口）。 */
export function __stepcodeEggsHourKeyForTest(now) {
  if (process.env.NODE_ENV !== "test") throw new Error("__stepcodeEggsHourKeyForTest 仅在 NODE_ENV=test 下可用");
  return stepcodeEggsHourKey(now);
}

/**
 * 猫猫旅行按每个账号自己的 arrive_at 驱动，不使用每日固定时刻。
 * 启动后先校准一次；失败只把该账号延后十分钟；达到日上限后次日自动恢复。
 */
export async function runWorkbuddyTravelAutoTick(now = new Date(), { run = runAllTasks } = {}) {
  const [config, state, accounts] = await Promise.all([
    readConfig(),
    readWorkbuddyTravelState(),
    readAccounts(),
  ]);
  if (config.autoTasks?.workbuddyTravel !== true) return [];
  const today = scheduleClock(now).dateKey;
  const nowMs = now.getTime();
  const due = accounts.filter((account) => {
    if (account.provider !== "codebuddy-cn" || account.enabled === false) return false;
    const scheduled = state.accounts[account.id];
    if (!scheduled) return true;
    if (scheduled.stoppedDate === today) return false;
    return !Number.isFinite(Number(scheduled.nextAt)) || Number(scheduled.nextAt) <= nowMs;
  });

  const ran = [];
  for (const account of due) {
    let results;
    try {
      results = await run({
        accountId: account.id,
        tasks: ["workbuddyTravel"],
        trigger: "travel-auto",
      });
    } catch (err) {
      if (err.code === "task_busy") break;
      const message = err.message || String(err);
      const noActiveBuddy = /no\s+active\s+buddy/i.test(message);
      await updateWorkbuddyTravelAccount(account.id, {
        nextAt: noActiveBuddy ? null : nowMs + TRAVEL_RETRY_MS,
        stoppedDate: noActiveBuddy ? today : null,
        lastError: message,
      });
      ran.push({ key: "workbuddyTravel", accountId: account.id, outcome: noActiveBuddy ? "no-active-buddy" : "failed", nextAt: noActiveBuddy ? null : nowMs + TRAVEL_RETRY_MS });
      continue;
    }

    const task = results?.[0]?.tasks?.workbuddyTravel;
    const details = task?.details || {};
    const message = String(task?.message || results?.[0]?.error || "旅行任务未返回结果");
    const dailyLimit = details.dailyLimitReached === true || /今日旅行次数已达上限|旅行次数已达上限/.test(message);
    const noActiveBuddy = details.noActiveBuddy === true || /no\s+active\s+buddy/i.test(message);
    const stopToday = dailyLimit || noActiveBuddy;
    const arrivalSeconds = Number(details.arriveAt);
    const arriveAtMs = Number.isFinite(arrivalSeconds) && arrivalSeconds > 0 ? arrivalSeconds * 1000 : null;
    const failed = !task || task.status === "failed" || details.outcome === "failed";
    // 日上限与 no active buddy 都停到明天；其它失败才十分钟后重试。
    const nextAt = stopToday ? null : (arriveAtMs || nowMs + TRAVEL_RETRY_MS);
    await updateWorkbuddyTravelAccount(account.id, {
      nextAt,
      stoppedDate: stopToday ? today : null,
      retryCount: failed ? Number(state.accounts[account.id]?.retryCount || 0) + 1 : 0,
      lastMessage: message,
      lastError: failed ? message : "",
    });
    ran.push({
      key: "workbuddyTravel",
      accountId: account.id,
      outcome: dailyLimit ? "daily-limit" : noActiveBuddy ? "no-active-buddy" : failed ? "failed" : task.status,
      nextAt,
    });
  }
  return ran;
}

/**
 * 固定时刻任务每天执行一次；旅行另按上游到家时间驱动。
 * 「今天」与「现在几点」都按 SCHEDULE_TIMEZONE 计算（默认 Asia/Shanghai）。
 */
export async function runSchedulerTick(now = new Date(), { stepcodeTick = runStepcodeEggsAutoTick } = {}) {
  // ★ 重入保护（P1-1）：scheduler 是裸 setInterval(60s)，上一轮没跑完下一轮就进来
  //   → 与 runAllTasks 的全局闸门撞成 task_busy、盯守场口错过。本轮没结束就跳过。
  //   注意不能用「排队重跑」：慢成功路径仍会重叠。
  if (schedulerTickInFlight) {
    logWarn("tasks", "定时任务检查跳过：上一轮还没结束");
    return [];
  }
  schedulerTickInFlight = true;
  try {
  const [config, state] = await Promise.all([readConfig(), readSchedulerState()]);
  const auto = config.autoTasks || {};
  const configuredTimes = config.autoTaskTimes || {};
  const defaults = defaultTaskTimes();
  const clock = scheduleClock(now);
  const today = clock.dateKey;
  const nowMinutes = clock.minutes;
  const due = [];

  for (const task of TASK_DEFINITIONS) {
    if (task.key === "workbuddyTravel") continue;
    if (auto[task.key] !== true) continue;
    const time = resolveTaskTime(task.key, configuredTimes[task.key], defaults);
    if (nowMinutes < timeToMinutes(time)) continue;
    if (state.runs[task.key] === today) continue;
    due.push({ task, time });
  }

  const ran = await runWorkbuddyTravelAutoTick(now);
  // StepCode 活动场次盯守（arrival-driven）：只做廉价状态计算 + 挂定时器（P1-1）；
  // 网络工作已在 runStepcodeEggsAutoTick 内部放后台。异常不许掀掉当日排班（P2-1）。
  try {
    ran.push(...await stepcodeTick(now));
  } catch (err) {
    logWarn("tasks", `StepCode 盯守本轮失败（不影响排班任务）：${err?.message || err}`);
  }
  // 上游模型定时刷新：与 autoTasks 分开处理（全局操作，无账号维度）
  await runModelRefreshAutoTick(config, clock, ran);
  for (const { task, time } of due) {
    try {
      const results = await runAllTasks({
        tasks: [task.key],
        providers: task.providers,
        trigger: "scheduled",
      });
      await markTaskRun(task.key, today);
      ran.push({ key: task.key, time, accounts: results.length });
      await appendTaskLog({
        trigger: "scheduled",
        task: task.key,
        status: "scheduled",
        message: `计划 ${time} 触发，执行 ${results.length} 个账号`,
      });
      logInfo("tasks", `定时任务 ${task.label} 执行完成：${results.length} 个账号`);
    } catch (err) {
      if (err.code === "task_busy") {
        logWarn("tasks", `定时任务 ${task.label} 推迟：另一个任务正在执行`);
        await appendTaskLog({
          trigger: "scheduled",
          task: task.key,
          status: "deferred",
          message: "另一个任务正在执行，稍后重试",
        });
        break;
      }
      logWarn("tasks", `定时任务 ${task.label} 失败：${err.message || err}`);
      await markTaskRun(task.key, today);
      await appendTaskLog({
        trigger: "scheduled",
        task: task.key,
        status: "failed",
        message: err.message || String(err),
      });
    }
  }
  return ran;
  } finally {
    schedulerTickInFlight = false;
  }
}

/** 上一轮 runSchedulerTick 是否还在跑（重入保护，见函数头）。 */
let schedulerTickInFlight = false;

let schedulerTimer = null;
let schedulerKick = null;

/**
 * 上游模型定时刷新（2026-11-18，用户需求「模型列表能不能设置个时间每天定时刷新上游模型」）。
 *
 * ── 为什么独立于 autoTasks
 *   TASK_DEFINITIONS 里的每个任务都是「按 provider 遍历账号」执行（签到/领积分），
 *   而刷新模型是**全局的**：refreshAllModels 自己扫所有渠道，没有账号维度。
 *   塞进去会让 runAllTasks 拿到空 providers，语义和错误处理都不对。
 *
 * ── 幂等
 *   用 config.modelRefreshLastRun（YYYY-MM-DD）记录最近一次自动执行的日期，
 *   与 task-scheduler.json 的 runs 同一思路：进程重启不会同一天重复刷。
 *   写回 config 用 saveSettings，避免直接碰配置文件。
 *
 * ── 失败处理
 *   上游个别渠道刷新失败不该让整轮失败 —— refreshAllModels 内部已经逐渠道
 *   收集结果，这里只记日志。失败时**不写 lastRun**，让下一次 tick 重试。
 */
/**
 * 模型刷新正在执行（防重入）。
 *
 * ── 为什么必须有（2026-11-18 审查 P1）
 *   scheduler 是裸 setInterval(60_000)，`run()` 没有「上一轮还没跑完」的守卫；
 *   而 refreshAllModels **串行扫全部渠道**，单渠道超时 20~30s，渠道一多一轮就
 *   超过 60s。于是下一个 tick 时三道闸门全过（lastRun 还没写）→ 并发堆叠
 *   多轮全量刷新，上游被打成筛子。手动「刷新上游」按钮也没有与定时互斥。
 *
 *   加一个模块级 in-flight 标志：这一轮没结束，下一轮直接跳过。
 *   注意不能用「跳过并记账」的方式 —— 那种写法在慢成功路径下仍会重叠。
 */
let modelRefreshInFlight = false;

/**
 * 失败退避：连续失败时不要每分钟重试。
 *
 * ── 为什么要退避（同一轮审查）
 *   原设计「全部失败不写 lastRun，下一分钟重试」在**瞬时**故障下是对的，
 *   但两类**永久性**失败会被无限重试：①该渠道唯一账号被禁用（正是本次新加的
 *   功能）→ 拿不到凭据 → ok:false；②unsupported 的内置渠道永远 skipped。
 *   叠加起来就是「每分钟一次全量刷新 + 每分钟一条 failed task-log」，
 *   task-log.jsonl 还没有轮转。实测最坏情况：一整天的日志风暴。
 *
 *   策略：连续失败 N 次后放弃当天（写 lastRun 消费配额），次日再试。
 *   瞬时故障通常 1~2 次内恢复，不会误杀。
 */
const MODEL_REFRESH_MAX_ATTEMPTS = 3;
let modelRefreshFailStreak = 0;

async function runModelRefreshAutoTick(config, clock, ran) {
  if (config.modelRefreshEnabled !== true) return;
  const time = normalizeTaskTime(config.modelRefreshTime) || DEFAULT_MODEL_REFRESH_TIME;
  if (clock.minutes < timeToMinutes(time)) return;
  if (config.modelRefreshLastRun === clock.dateKey) return;
  // 防重入：上一轮（可能超过一个 tick）还没结束
  if (modelRefreshInFlight) return;

  modelRefreshInFlight = true;
  try {
    const { refreshAllModels } = await import("./model-refresh-service.js");
    const results = await refreshAllModels({});
    // 「跳过」不算失败（unsupported 渠道本来就不支持动态刷新），
    // 否则内置渠道多的部署会永远 okCount===0，天天进失败分支。
    const attempted = results.filter((r) => r && !r.skipped);
    const okCount = attempted.filter((r) => r.ok !== false).length;
    const realFailed = attempted.filter((r) => r.ok === false);

    const allFailed = attempted.length > 0 && okCount === 0;
    if (allFailed) {
      modelRefreshFailStreak += 1;
      const giveUp = modelRefreshFailStreak >= MODEL_REFRESH_MAX_ATTEMPTS;
      logWarn("tasks", `上游模型定时刷新全部失败（${realFailed.length} 个渠道），第 ${modelRefreshFailStreak}/${MODEL_REFRESH_MAX_ATTEMPTS} 次${giveUp ? "，今天不再重试" : "，稍后重试"}`);
      await appendTaskLog({
        trigger: "scheduled",
        task: "modelRefresh",
        status: "failed",
        message: `计划 ${time} 触发，${realFailed.length} 个渠道全部失败（第 ${modelRefreshFailStreak} 次${giveUp ? "，已放弃今日" : ""}）：${realFailed.slice(0, 3).map((r) => r.provider).join(", ")}`,
      });
      if (giveUp) {
        // 消费掉今天的配额，避免每分钟重试到午夜
        const { saveSettings } = await import("./settings-service.js");
        await saveSettings({ modelRefreshLastRun: clock.dateKey });
        modelRefreshFailStreak = 0;
      }
      return;
    }

    modelRefreshFailStreak = 0;
    const { saveSettings } = await import("./settings-service.js");
    await saveSettings({ modelRefreshLastRun: clock.dateKey });
    ran.push({ key: "modelRefresh", time, accounts: 0, providers: okCount });
    await appendTaskLog({
      trigger: "scheduled",
      task: "modelRefresh",
      status: "scheduled",
      message: `计划 ${time} 触发，刷新 ${okCount} 个渠道${realFailed.length ? `（${realFailed.length} 个失败）` : ""}`,
    });
    logInfo("tasks", `上游模型定时刷新完成：${okCount} 个渠道成功${realFailed.length ? `，${realFailed.length} 个失败` : ""}`);
  } catch (err) {
    /**
     * ★ 2026-11-18 审查补：catch 路径也要有放弃上限。
     *
     * per-channel 失败会进 results 不 throw，所以常规故障已被上面的退避覆盖；
     * 但**持续性抛错**（accounts.json 结构损坏、磁盘故障导致 saveSettings 反复失败）
     * 会每分钟重试 + 每分钟一条日志，没有当日上限。
     * 这里复用同一计数器与上限：达到后消费当天配额，次日再试。
     */
    modelRefreshFailStreak += 1;
    const giveUp = modelRefreshFailStreak >= MODEL_REFRESH_MAX_ATTEMPTS;
    logWarn("tasks", `上游模型定时刷新失败（第 ${modelRefreshFailStreak}/${MODEL_REFRESH_MAX_ATTEMPTS} 次${giveUp ? "，今天不再重试" : ""}）：${err.message || err}`);
    await appendTaskLog({
      trigger: "scheduled",
      task: "modelRefresh",
      status: "failed",
      message: `${err.message || String(err)}（第 ${modelRefreshFailStreak} 次${giveUp ? "，已放弃今日" : ""}）`,
    });
    if (giveUp) {
      try {
        const { saveSettings } = await import("./settings-service.js");
        await saveSettings({ modelRefreshLastRun: clock.dateKey });
      } catch (saveErr) {
        // 连落盘都失败：记一条，但不再抛（否则 finally 之后的拒绝会被 setInterval 吞掉）
        logWarn("tasks", `模型定时刷新放弃标记落盘失败：${saveErr.message || saveErr}`);
      }
      modelRefreshFailStreak = 0;
    }
  } finally {
    modelRefreshInFlight = false;
  }
}

/**
 * 后台调度器：每分钟检查计划；只有 autoTasks 有任一项开启时才执行。
 * 默认关闭，避免在用户不知情时产生上游请求。
 */
export function startTaskScheduler({ tickMs = 60_000, initialDelayMs = 5_000 } = {}) {
  if (schedulerTimer) return schedulerTimer;
  const run = () => {
    runSchedulerTick().catch((err) => {
      logWarn("tasks", `定时任务检查失败：${err.message || err}`);
    });
  };
  schedulerTimer = setInterval(run, tickMs);
  schedulerTimer.unref?.();
  schedulerKick = setTimeout(run, initialDelayMs);
  schedulerKick.unref?.();
  return schedulerTimer;
}
