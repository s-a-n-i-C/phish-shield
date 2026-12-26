import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeUrl, blocklistKey, decodePunycode, isOneEditApart, splitHost } from '../src/detector.js';

const level = (url, options) => analyzeUrl(url, options).level;

const cases = {
  safe: [
    'https://www.paypal.com/signin',
    'https://accounts.google.com/',
    'https://www.google.co.uk/',
    'https://www.amazon.eg/',
    'https://login.microsoftonline.com/',
    'https://s3.amazonaws.com/bucket',
    'https://microsoft.github.io/',
    'https://google.okta.com/',
    'https://pineapple.com/',
    'https://example.com/paypal/login',
    'http://localhost:3000/login',
    'http://192.168.1.1/',
    'https://münchen.de/',
    'chrome://settings',
    'not a url',
  ],
  warn: [
    'https://paypall.com/',
    'https://paypal.xyz/',
    'https://netflix-fans.com/',
    'https://paypal-login.example.com/',
    'http://203.0.113.7/login',
    'https://paypal.com@example.net/',
  ],
  danger: [
    'https://paypa1.com/',
    'https://rnicrosoft.com/',
    'https://pаypal.com/', // Cyrillic "а"
    'https://paypal.com.login-check.xyz/',
    'https://paypal-verify.com/',
    'https://secure-g00gle.com/',
  ],
};

for (const [expected, urls] of Object.entries(cases)) {
  for (const url of urls) {
    test(`${expected}: ${url}`, () => assert.equal(level(url), expected));
  }
}

test('every warning explains itself', () => {
  for (const url of [...cases.warn, ...cases.danger]) {
    assert.ok(analyzeUrl(url).reasons.length > 0, url);
  }
});

test('blocklist matches the page but not the whole host', () => {
  const blocklist = new Set([blocklistKey('https://sites.example.com/bad/')]);
  assert.equal(level('https://sites.example.com/bad?id=1#x', { blocklist }), 'danger');
  assert.equal(level('https://sites.example.com/good', { blocklist }), 'safe');
});

test('allowlist overrides a warning for that host only', () => {
  const allowlist = new Set(['paypa1.com']);
  assert.equal(level('https://paypa1.com/', { allowlist }), 'safe');
  assert.equal(level('https://www.paypa1.com/', { allowlist }), 'danger');
});

test('punycode decoding', () => {
  assert.equal(decodePunycode('mnchen-3ya'), 'münchen');
  assert.throws(() => decodePunycode('a-!'), RangeError);
});

test('edit distance', () => {
  assert.ok(isOneEditApart('paypla', 'paypal'));
  assert.ok(isOneEditApart('paypa', 'paypal'));
  assert.ok(!isOneEditApart('paypal', 'paypal'));
  assert.ok(!isOneEditApart('payment', 'paypal'));
});

test('two-part country suffixes', () => {
  assert.equal(splitHost('www.example.co.uk').domain, 'example.co.uk');
  assert.equal(splitHost('a.b.example.com').domain, 'example.com');
});
