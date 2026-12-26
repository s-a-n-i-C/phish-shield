const VERDICTS = {
  safe: 'No warning signs found',
  warn: 'This site looks suspicious',
  danger: 'This may be a phishing site',
};

const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
const isWebPage = /^https?:/.test(tab?.url ?? '');
const result = isWebPage ? await chrome.runtime.sendMessage({ type: 'check', url: tab.url }) : null;

document.getElementById('verdict').textContent = result ? VERDICTS[result.level] : 'This page can’t be checked';
document.getElementById('host').textContent = result?.host ?? '';
for (const reason of result?.reasons ?? []) {
  const item = document.createElement('li');
  item.textContent = reason;
  document.getElementById('reasons').append(item);
}

const { blocklistUpdated } = await chrome.storage.local.get('blocklistUpdated');
document.getElementById('updated').textContent = blocklistUpdated
  ? `Phishing list updated ${new Date(blocklistUpdated).toLocaleString()}`
  : 'Phishing list not downloaded yet';
