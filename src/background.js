import { analyzeUrl, blocklistKey } from './detector.js';

const FEED_URL = 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt';
const FEED_ALARM = 'update-blocklist';

async function updateBlocklist() {
  try {
    const response = await fetch(FEED_URL, { cache: 'no-cache', credentials: 'omit' });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const keys = [];
    for (const line of (await response.text()).split('\n')) {
      try {
        if (line.trim()) keys.push(blocklistKey(line.trim()));
      } catch {
        // Skip malformed entries.
      }
    }
    if (keys.length) await chrome.storage.local.set({ blocklist: keys, blocklistUpdated: Date.now() });
  } catch (error) {
    // Keep the previous list; the address checks still work without it.
    console.warn('Blocklist update failed:', error);
  }
}

async function check(url) {
  const { blocklist = [], allowlist = [] } = await chrome.storage.local.get(['blocklist', 'allowlist']);
  const { sessionAllowed = [] } = await chrome.storage.session.get('sessionAllowed');
  return analyzeUrl(url, {
    blocklist: new Set(blocklist),
    allowlist: new Set([...allowlist, ...sessionAllowed]),
  });
}

async function allowHost(host, permanent) {
  const area = permanent ? chrome.storage.local : chrome.storage.session;
  const key = permanent ? 'allowlist' : 'sessionAllowed';
  const { [key]: hosts = [] } = await area.get(key);
  await area.set({ [key]: [...new Set([...hosts, host])] });
}

async function handle(message, sender) {
  const fromExtension = sender.url?.startsWith(chrome.runtime.getURL(''));
  if (message.type === 'page-opened' && sender.tab) {
    const result = await check(sender.url);
    if (result.level === 'danger') {
      const page = `${chrome.runtime.getURL('src/warning.html')}?url=${encodeURIComponent(sender.url)}`;
      await chrome.tabs.update(sender.tab.id, { url: page });
    }
    return result;
  }
  if (message.type === 'check' && fromExtension) return check(message.url);
  if (message.type === 'allow' && fromExtension) {
    await allowHost(message.host, message.permanent);
    return true;
  }
  return null;
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handle(message, sender).then(sendResponse, (error) => {
    console.error(error);
    sendResponse(null);
  });
  return true;
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create(FEED_ALARM, { periodInMinutes: 360 });
  updateBlocklist();
});
chrome.runtime.onStartup.addListener(updateBlocklist);
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === FEED_ALARM) updateBlocklist();
});
