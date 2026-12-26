const target = new URL(new URLSearchParams(location.search).get('url'));
if (!['http:', 'https:'].includes(target.protocol)) throw new Error('Unsupported address');

const result = await chrome.runtime.sendMessage({ type: 'check', url: target.href });
document.getElementById('host').textContent = target.hostname;
for (const reason of result?.reasons ?? []) {
  const item = document.createElement('li');
  item.textContent = reason;
  document.getElementById('reasons').append(item);
}

async function open(permanent) {
  const host = target.hostname.replace(/\.$/, '');
  await chrome.runtime.sendMessage({ type: 'allow', host, permanent });
  location.replace(target.href);
}

// Going back in history could land on the blocked page again, so open a new tab page.
document.getElementById('back').addEventListener('click', () => chrome.tabs.update({ url: 'chrome://newtab/' }));
document.getElementById('once').addEventListener('click', () => open(false));
document.getElementById('always').addEventListener('click', () => open(true));
