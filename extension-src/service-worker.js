// Quov MV3 Service Worker — stateless (all persistence via chrome.storage.local)

chrome.runtime.onInstalled.addListener(async () => {
  try {
    await chrome.action.setBadgeText({ text: "PQ" });
    await chrome.action.setBadgeBackgroundColor({ color: "#D92332" });
    await chrome.action.setBadgeTextColor({ color: "#F4F4F6" });
  } catch (err) {
    console.error("[Quov SW] Failed to initialize action badge:", err);
  }
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  (async () => {
    try {
      if (message?.type === "QUOV_GET_STATE") {
        const stored = await chrome.storage.local.get("quov_wallet_state");
        sendResponse({ ok: true, state: stored.quov_wallet_state ?? null });
        return;
      }
      if (message?.type === "QUOV_SAVE_STATE") {
        await chrome.storage.local.set({ quov_wallet_state: message.payload ?? null });
        sendResponse({ ok: true });
        return;
      }
      sendResponse({ ok: false, error: "UNKNOWN_MESSAGE" });
    } catch (err) {
      sendResponse({ ok: false, error: String(err) });
    }
  })();
  return true;
});
