// Asks the background worker to rate this page. Dangerous pages are replaced by
// the warning page; suspicious ones get a banner once a password field appears.
(async () => {
  const result = await chrome.runtime.sendMessage({ type: 'page-opened' });
  if (result?.level !== 'warn') return;

  function showBanner() {
    const host = document.createElement('div');
    host.id = 'phish-shield-banner';
    host.style.cssText = 'all:initial;position:fixed;inset:0 0 auto 0;z-index:2147483647';
    const root = host.attachShadow({ mode: 'closed' });

    const bar = document.createElement('div');
    bar.setAttribute('role', 'alert');
    bar.style.cssText = 'display:flex;gap:16px;align-items:center;padding:12px 16px;' +
      'background:#7a2e00;color:#fff;font:15px/1.4 system-ui,sans-serif';
    const text = document.createElement('div');
    text.style.flex = '1';
    const title = document.createElement('strong');
    title.textContent = 'Check this site before typing your password. ';
    text.append(title, result.reasons.join(' '));

    const close = document.createElement('button');
    close.textContent = 'Dismiss';
    close.style.cssText = 'font:inherit;padding:6px 12px;border:1px solid #fff;border-radius:6px;' +
      'background:transparent;color:#fff;cursor:pointer';
    close.addEventListener('click', () => host.remove());

    bar.append(text, close);
    root.append(bar);
    document.documentElement.append(host);
  }

  function hasPasswordField() {
    return document.querySelector('input[type="password"]') !== null;
  }

  if (hasPasswordField()) {
    showBanner();
    return;
  }
  const observer = new MutationObserver(() => {
    if (!hasPasswordField()) return;
    observer.disconnect();
    showBanner();
  });
  observer.observe(document, { childList: true, subtree: true, attributes: true, attributeFilter: ['type'] });
})();
