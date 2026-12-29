chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "aegis-inspect-selection",
    title: "Inspect with AEGIS TRUST",
    contexts: ["selection", "link"],
  });
});

chrome.contextMenus.onClicked.addListener((info) => {
  const payload = {
    text: info.selectionText || "",
    url: info.linkUrl || "",
    capturedAt: new Date().toISOString(),
  };
  chrome.storage.local.set({ pendingScan: payload }, () => {
    chrome.action.openPopup().catch(() => {
      // Some browser states disallow programmatic popup opening; user can click icon.
    });
  });
});
