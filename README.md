# Phish Shield

A browser extension for Chrome and Edge that warns you about phishing sites before you type a password, and tells you why.

**Status:** early version (0.1.0). It is not in the Chrome Web Store yet.

## What it checks

- **Known phishing pages**, using the public [OpenPhish](https://openphish.com/) feed, refreshed every 6 hours
- **Lookalike names**, such as `paypa1.com`, `rnicrosoft.com`, or names using letters from other alphabets
- **Misleading addresses**, such as `paypal.com.login-check.xyz` or `paypal.com@example.net`
- **Brand names combined with bait words**, such as `paypal-verify.com`
- **Bare IP addresses** used in place of a site name

Dangerous pages are replaced by a warning page. Suspicious pages show a banner when they contain a password field.

## Privacy

Every check runs on your device. The extension does not send the addresses you visit anywhere. Its only network request downloads the phishing list from GitHub.

## Install

1. Download this repository (**Code → Download ZIP**) and unzip it.
2. Open `chrome://extensions` or `edge://extensions`.
3. Turn on **Developer mode**.
4. Click **Load unpacked** and choose the unzipped folder.

## Limitations

- No tool catches every phishing site. A page without a warning is not proven safe.
- Lookalike checks cover a short list of brands, in [`src/detector.js`](src/detector.js).
- Country domain endings are recognized with a simplified rule, not the full Public Suffix List.
- Password fields inside embedded frames or shadow DOM do not trigger the banner.
- A page can start loading before the warning replaces it.

## Development

There are no dependencies and no build step. Tests need Node.js 20 or later:

```
npm test
```

The scoring logic is in `src/detector.js` and uses no browser APIs. When you change a rule, add an address it should catch and a legitimate one it should leave alone to `test/detector.test.js`.

Reports of missed phishing patterns and false alarms are welcome in the issues.

## License

[MIT](LICENSE). The OpenPhish feed is a separate service with its own terms.
