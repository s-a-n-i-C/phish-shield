// URL analysis. Pure functions with no browser APIs, so Node can test them.

// Brands that are often impersonated, with domains they really use.
export const BRANDS = {
  paypal: ['paypal.com', 'paypal.me', 'paypalobjects.com'],
  google: ['google.com', 'googleapis.com', 'googleusercontent.com', 'withgoogle.com'],
  microsoft: ['microsoft.com', 'microsoftonline.com', 'live.com', 'office.com'],
  apple: ['apple.com', 'icloud.com'],
  icloud: ['icloud.com', 'apple.com'],
  amazon: ['amazon.com', 'amazonaws.com', 'amazon.jobs'],
  facebook: ['facebook.com', 'fb.com'],
  instagram: ['instagram.com'],
  whatsapp: ['whatsapp.com', 'whatsapp.net'],
  netflix: ['netflix.com'],
  linkedin: ['linkedin.com'],
  github: ['github.com', 'github.io', 'githubusercontent.com', 'github.dev', 'github.blog'],
  dropbox: ['dropbox.com'],
  binance: ['binance.com', 'binance.us'],
  coinbase: ['coinbase.com'],
  metamask: ['metamask.io'],
};

const LURE_WORDS = new Set([
  'login', 'signin', 'logon', 'verify', 'verification', 'secure', 'security',
  'account', 'accounts', 'update', 'support', 'billing', 'password', 'recovery',
  'unlock', 'confirm', 'wallet', 'auth',
]);

// Approximation of the Public Suffix List: enough for common two-part suffixes.
const SECOND_LEVEL = new Set(['co', 'com', 'net', 'org', 'gov', 'edu', 'ac']);

// Characters that look like Latin letters or are used in place of them.
const CONFUSABLES = {
  а: 'a', е: 'e', о: 'o', р: 'p', с: 'c', у: 'y', х: 'x', і: 'i', ј: 'j', ѕ: 's',
  ԁ: 'd', ո: 'n', һ: 'h', ӏ: 'l', к: 'k', м: 'm', т: 't', в: 'b', г: 'r',
  α: 'a', ο: 'o', ρ: 'p', ν: 'v', ι: 'i', κ: 'k', τ: 't', ı: 'i', ɡ: 'g',
  0: 'o', 1: 'l', 3: 'e', 5: 's',
};

export const THRESHOLDS = { warn: 30, danger: 60 };

// RFC 3492 decoder for one label, without its "xn--" prefix.
export function decodePunycode(input) {
  const output = [];
  const split = input.lastIndexOf('-');
  if (split > 0) output.push(...input.slice(0, split));
  let n = 128, i = 0, bias = 72;
  let pos = split > 0 ? split + 1 : 0;
  while (pos < input.length) {
    const start = i;
    for (let weight = 1, k = 36; ; k += 36) {
      const code = input.charCodeAt(pos++);
      let digit;
      if (code >= 48 && code <= 57) digit = code - 22;
      else if (code >= 97 && code <= 122) digit = code - 97;
      else throw new RangeError('Invalid punycode');
      i += digit * weight;
      const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (digit < t) break;
      weight *= 36 - t;
    }
    const length = output.length + 1;
    let delta = start === 0 ? Math.floor(i / 700) : Math.floor((i - start) / 2);
    delta += Math.floor(delta / length);
    let k = 0;
    for (; delta > 455; k += 36) delta = Math.floor(delta / 35);
    bias = k + Math.floor((36 * delta) / (delta + 38));
    n += Math.floor(i / length);
    i %= length;
    output.splice(i++, 0, String.fromCodePoint(n));
  }
  return output.join('');
}

function toUnicode(label) {
  if (!label.startsWith('xn--')) return label;
  try {
    return decodePunycode(label.slice(4));
  } catch {
    return label;
  }
}

// Reduce a label to what it looks like, so "pаypa1" and "paypal" match.
export function skeleton(label) {
  return [...label.normalize('NFKD').replace(/\p{M}/gu, '')]
    .map((ch) => CONFUSABLES[ch] ?? ch)
    .join('')
    .replaceAll('rn', 'm')
    .replaceAll('vv', 'w');
}

// True when one insertion, deletion, substitution or adjacent swap separates a and b.
export function isOneEditApart(a, b) {
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && a[i] === b[i]) i++;
  if (a.length > b.length) return a.slice(i + 1) === b.slice(i);
  if (a.length < b.length) return a.slice(i) === b.slice(i + 1);
  return a.slice(i + 1) === b.slice(i + 1) ||
    (a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2));
}

export function splitHost(host) {
  const labels = host.split('.');
  const twoPart = labels.length > 2 && labels.at(-1).length === 2 && SECOND_LEVEL.has(labels.at(-2));
  const suffixSize = twoPart ? 2 : 1;
  return {
    domain: labels.slice(-suffixSize - 1).join('.'),
    name: labels.at(-suffixSize - 1) ?? '',
    subdomains: labels.slice(0, -suffixSize - 1),
    suffix: labels.slice(-suffixSize).join('.'),
  };
}

// Key used for blocklist matching. Query strings and fragments are ignored.
export function blocklistKey(rawUrl) {
  const url = new URL(rawUrl);
  return url.host + url.pathname.replace(/\/+$/, '');
}

function isIpAddress(host) {
  return host.startsWith('[') || /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}

function isPrivateHost(host) {
  return host === 'localhost' || host.endsWith('.localhost') || host === '[::1]' ||
    /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host) && isIpAddress(host);
}

function brandSignals(host) {
  const { domain, name, subdomains, suffix } = splitHost(host);
  for (const domains of Object.values(BRANDS)) {
    if (domains.includes(domain)) return [];
  }

  const shown = toUnicode(name);
  const look = skeleton(shown);
  const tokens = shown.split('-');
  const allTokens = [...subdomains.flatMap((s) => s.split('-')), ...tokens];
  const hasLure = allTokens.some((t) => LURE_WORDS.has(t));
  const signals = [];

  for (const [brand, domains] of Object.entries(BRANDS)) {
    const official = domains[0];
    const embedded = domains.find((d) => `.${subdomains.join('.')}.`.includes(`.${d}.`));
    if (embedded) {
      signals.push({ score: 70, reason: `The address contains "${embedded}", but the site really belongs to "${domain}".` });
    } else if (name === brand) {
      // Many brands own their name in country domains (google.co.uk, amazon.eg).
      if (suffix.split('.').at(-1).length !== 2) {
        signals.push({ score: 35, reason: `This uses the name "${brand}", but its usual site is ${official}.` });
      }
    } else if (look === brand) {
      signals.push({ score: 70, reason: `"${shown}" is written to look like "${brand}". The usual site is ${official}.` });
    } else if (tokens.length > 1 && tokens.some((t) => skeleton(t) === brand)) {
      const disguised = !tokens.includes(brand);
      signals.push({ score: disguised || hasLure ? 60 : 30, reason: `"${shown}" uses the name "${brand}", but its usual site is ${official}.` });
    } else if (brand.length >= 6 && isOneEditApart(look, brand)) {
      signals.push({ score: 40, reason: `"${shown}" is one letter away from "${brand}". The usual site is ${official}.` });
    } else if (subdomains.some((s) => s.split('-').some((t) => skeleton(toUnicode(t)) === brand))) {
      signals.push({ score: hasLure ? 40 : 15, reason: `"${brand}" appears before the real domain, which is "${domain}".` });
    }
  }
  // One impersonated brand is enough; do not add up overlapping matches.
  return signals.sort((a, b) => b.score - a.score).slice(0, 1);
}

/**
 * Rate a URL.
 * @returns {{level: 'safe'|'warn'|'danger', score: number, host: string, reasons: string[]}}
 */
export function analyzeUrl(rawUrl, { blocklist = new Set(), allowlist = new Set() } = {}) {
  const safe = (host = '') => ({ level: 'safe', score: 0, host, reasons: [] });
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    return safe();
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return safe();

  const host = url.hostname.replace(/\.$/, '');
  if (isPrivateHost(host) || allowlist.has(host)) return safe(host);

  const signals = [];
  if (blocklist.has(blocklistKey(rawUrl))) {
    signals.push({ score: 100, reason: 'This page is on a public list of known phishing pages.' });
  }
  if (isIpAddress(host)) {
    signals.push({ score: 35, reason: 'The address is a bare IP number instead of a site name.' });
  } else {
    signals.push(...brandSignals(host));
  }
  if (url.username) {
    signals.push({ score: 40, reason: `The text before "@" in the address is a decoy. The real site is "${host}".` });
  }

  const score = Math.min(100, signals.reduce((sum, s) => sum + s.score, 0));
  const level = score >= THRESHOLDS.danger ? 'danger' : score >= THRESHOLDS.warn ? 'warn' : 'safe';
  return { level, score, host, reasons: signals.map((s) => s.reason) };
}
