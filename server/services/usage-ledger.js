import { directFetch } from "../../net/direct-fetch.js";
import { readLedgerCache, writeLedgerCache, MAX_PAGES, LOOMY_PAGE_SIZE } from "../../store/usage-ledger-store.js";

/**
 * 消费流水累加（Loomy / 小浣熊）。
 *
 * 这两个渠道上游只报「当前余额」，没有总额度与累计消耗，所以「已用」只能从
 * 消费流水里累加出来。流水按时间倒序返回，我们用 `lastLedgerId` 做增量游标：
 * 从第 1 页开始翻，遇到上次已见过的记录即停——后续新增的消耗只占最前面几页，
 * 稳态下每次只需 1~2 次请求，而不是每次都翻 40 多页。
 *
 * 结果由 usage-ledger-store 落盘并带 TTL，页面刷新不会反复触发全量翻页。
 */

const TIMEOUT_MS = 8000;

/** 把「已见过的 id」之前的记录累加金额；返回本次新增累加值与最新 id。 */
function accumulateUntilSeen(list, lastLedgerId, pickId, pickDelta) {
  let added = 0;
  let newestId = null;
  for (const item of list) {
    const id = String(pickId(item) || "");
    if (newestId === null) newestId = id || null;
    if (lastLedgerId && id && id === lastLedgerId) break; // 追上上次的进度
    added += pickDelta(item);
  }
  return { added, newestId };
}

/**
 * Loomy 累计消耗。
 *
 * 记录形如 { ledgerId, direction, pointsActual, description }；
 * 只有 direction=debit 是消耗（实测流水全是 debit「模型调用扣分」）。
 * 注意：服务端把 page_size 锁死在 20（传更大值也只返回 20 条），必须按 20 翻页。
 */
async function loomySpent(account, token) {
  const cached = await readLedgerCache(account.id);
  if (cached?.fresh) return { spent: cached.spent, cached: true };

  const headers = {
    Authorization: `Bearer ${token}`,
    token,
    "loomy-version": "0.9.38",
    Accept: "application/json",
  };
  let spent = cached?.spent || 0;
  let cursor = cached?.lastLedgerId || null;
  let newestId = null;
  let pages = 0;

  for (let page = 1; page <= MAX_PAGES; page++) {
    const res = await directFetch(
      `https://loomyad.xunfei.cn/api/v1/points/records?record_type=all&page_no=${page}&page_size=${LOOMY_PAGE_SIZE}`,
      { headers, signal: AbortSignal.timeout(TIMEOUT_MS) }
    );
    if (!res.ok) break;
    const json = await res.json().catch(() => null);
    const list = Array.isArray(json?.data?.list) ? json.data.list : [];
    if (list.length === 0) break;
    pages += 1;

    const { added, newestId: firstId } = accumulateUntilSeen(
      list,
      cursor,
      (it) => it.ledgerId,
      (it) => (String(it.direction) === "debit" ? Math.abs(Number(it.pointsActual) || 0) : 0)
    );
    spent += added;
    if (newestId === null && firstId) newestId = firstId;
    // 追上上次进度：说明这一页之前已全部计入过
    if (cursor && added === 0 && pages > 0) {
      const hit = list.some((it) => String(it.ledgerId || "") === cursor);
      if (hit) break;
    }
    if (list.length < LOOMY_PAGE_SIZE) break; // 到底了
  }

  await writeLedgerCache(account.id, { spent, lastLedgerId: newestId || cursor });
  return { spent, cached: false };
}

/**
 * 小浣熊累计消耗。
 * bills 记录形如 { bill_id, event_name, biz_type, points }，points 为负表示消耗。
 * limit 生效（500/页），一条账单页就能覆盖大部分历史。
 */
async function xhxSpent(account, token) {
  const cached = await readLedgerCache(account.id);
  if (cached?.fresh) return { spent: cached.spent, cached: true };

  // 与真实对话同源的桌面身份（见 gateway/xiaohuanxiong.js）。
  const { xiaohuanxiongDesktopHeaders } = await import("../../gateway/xiaohuanxiong.js");
  const headers = xiaohuanxiongDesktopHeaders(token);
  const LIMIT = 500;
  let spent = cached?.spent || 0;
  const cursor = cached?.lastLedgerId || null;
  let newestId = null;

  for (let page = 0; page < MAX_PAGES; page++) {
    const offset = page * LIMIT;
    const res = await directFetch(
      `https://xiaohuanxiong.com/api/web/points/v1/bills?paging.limit=${LIMIT}&paging.offset=${offset}`,
      { headers, signal: AbortSignal.timeout(TIMEOUT_MS) }
    );
    if (!res.ok) break;
    const json = await res.json().catch(() => null);
    const list = Array.isArray(json?.data?.items) ? json.data.items : [];
    if (list.length === 0) break;

    const { added, newestId: firstId } = accumulateUntilSeen(
      list,
      cursor,
      (it) => it.bill_id,
      (it) => {
        const p = Number(it.points) || 0;
        return p < 0 ? -p : 0; // 只累计消耗（负分）
      }
    );
    spent += added;
    if (newestId === null && firstId) newestId = firstId;

    // 追上上次进度即可停（新增账单只会出现在最前面的页）
    if (cursor && list.some((it) => String(it.bill_id || "") === cursor)) break;
    if (list.length < LIMIT) break;
  }

  await writeLedgerCache(account.id, { spent, lastLedgerId: newestId || cursor });
  return { spent, cached: false };
}

/**
 * 按 family 累加累计消耗。
 * @returns {Promise<{spent:number, cached:boolean}|null>} 不支持的渠道返回 null
 */
export async function cumulativeSpent(family, account, token) {
  if (!token) return null;
  try {
    if (family === "loomy") return await loomySpent(account, token);
    if (family === "xiaohuanxiong") return await xhxSpent(account, token);
    return null;
  } catch {
    // 流水查询失败不影响余额展示：退回缓存值（拿不到就是 0）
    const cached = await readLedgerCache(account.id);
    return cached ? { spent: cached.spent, cached: true } : null;
  }
}
