/**
 * xiaohuanxiong —— 渠道常量（从 providers.js 拆出，逐字未改）。
 * 修改此文件只影响该渠道；新增渠道在 accounts/providers/index.js 注册。
 *
 * ── User-Agent 为什么不能再写 xhx2api/0.1.0（2026-12-09）──────────
 * 上游按 UA 判定客户端形态。旧值是一串自报名字的伪造标识，官方客户端是
 * `raccoon-work/1.1.5` 那套 Electron UA（见 gateway/xiaohuanxiong.js 的
 * DESKTOP_UA_BASE 与 protocol/xiaohuanxiong-desktop/REVERSE.md）。
 *
 * 用旧 UA 不只是「不够像」：`model_catalog` 会**返回另一份目录**。实测同一账号
 * 两种 UA 拉到的模型名不同（旧 UA 得到 `sn-deepseek-v4-1-flash`，真实可用的
 * 是 `sn-deepseek-v4-1-flash-1017`），于是目录里列出的名字发出去会被上游
 * 静默回落到默认模型并照常扣积分。
 *
 * 这里与通道代码保持一致：真实调用走 gateway/xiaohuanxiong.js 的 desktopHeaders
 * （带完整桌面头 + UA 内嵌参数），本文件只给「通用链路」兜底，UA 取同一个基串。
 */
export const xiaohuanxiong = {
    id: "xiaohuanxiong",
    label: "小浣熊",
    family: "xiaohuanxiong",
    channel: "xiaohuanxiong",
    host: "xiaohuanxiong.com",
    auth: "bearer",
    chat: {
      baseUrl: "https://xiaohuanxiong.com/api/web/llm/v2/chat/completions",
      forceStream: true,
      format: "openai",
    },
    headers: {
      Accept: "*/*",
      // 与 gateway/xiaohuanxiong.js::DESKTOP_UA_BASE 同源（官方 1.1.5 桌面端）。
      // 内嵌的 Raccoon-Device-ID 由通道代码按账号派生后补上，这里只给基串。
      "User-Agent":
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) " +
        "raccoon-work/1.1.5 Chrome/128.0.0.0 Electron/32.0.0 Safari/537.36",
      "X-Client-Name": "raccoon-work",
      "X-Client-Platform": "desktop-windows",
      "X-Client-Version": "1.1.5",
      "X-Client-Page": "background",
      "X-Raccoon-Language": "zh",
    },
};
