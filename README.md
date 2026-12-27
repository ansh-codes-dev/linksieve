# LinkSieve

Offline URL, JWT, and payload inspector built with plain HTML, CSS, and vanilla JavaScript. Everything parses inside the browser tab with no backend, bundler, or external libraries.

Live site (once Pages is enabled): https://ansh-codes-dev.github.io/linksieve/

## What it does

- **URL check** — Flags risky schemes (`javascript:`, `vbscript:`, `data:`, `file:`, plain `http:`), userinfo (`@`), raw/hex IPs, `xn--` punycode, shorteners, suspicious TLDs, deep subdomains, non-standard ports, executable file extensions, heavy hyphenation, lookalike brand names (including `1` mapped to `l`/`i`), and auth keywords. Decodes double URL-encoding and Base64 values, detects nested external redirects, lets you toggle tracker stripping (`utm_*`, `fbclid`, `gclid`, etc.) or strip every query param, copies defanged links (`hxxps` / `[.]`), and exports a JSON report with userinfo passwords masked.
- **JWT decode** — Strips `Bearer ` prefixes and stray whitespace, splits and pretty-prints header/payload JSON, displays `iat`/`nbf`/`exp` timestamps in UTC with relative time (flags millisecond values), and warns on `alg: none`, empty signatures, `jwk`/`jku`/`x5u` headers, suspicious `kid` paths, and `crit` extensions. Includes an optional local HS256 verifier via Web Crypto.
- **Payload & entropy** — Auto-peels up to 8 layers of URL percent encoding, HTML entities, `\uXXXX` / `\u{...}` escapes, Hex (plain, `\x`, `0x`, space/colon/hyphen-separated), and Base64/Base64URL, or steps through one layer at a time. Includes quick encoders (URL, Base64, Hex, HTML with `&#39;`, and ROT13) plus a character-pool entropy estimator with rough crack-time math and a low-variety warning.

Built-in samples use reserved `.example` / `.test` domains and the `192.0.2.45` documentation IP so nothing points at live third-party sites. For the **Demo HS256** sample token, use secret `demo-secret` (`expired-demo` for the expired sample).

## Keyboard shortcuts

- `1`, `2`, `3` — Switch between tabs (when not typing in a field)
- `T` — Toggle light / dark theme
- `Ctrl+Enter` / `Cmd+Enter` — Run the active tool
- `Esc` — Clear the active tab (or just the focused secret / entropy input)

## Files

- `index.html` — Layout, ARIA tab markup, inline SVG favicon, and strict CSP
- `style.css` — Light/dark theme tokens and responsive styling
- `url-tools.js` — URL parsing, heuristics, tracker stripping, defanging, and JSON report builder
- `payload-tools.js` — JWT parsing, HS256 Web Crypto verification, encoding peeler, and entropy math
- `app.js` — DOM rendering (`textContent` / `createElement`, no `innerHTML`), theme persistence, and shortcuts

## Run locally

Serve over `127.0.0.1` instead of opening `index.html` directly via `file://`, because Web Crypto (`crypto.subtle`) and Clipboard API require `localhost` or `https://`:

```bash
git clone https://github.com/ansh-codes-dev/linksieve.git
cd linksieve
python3 -m http.server 8000 --bind 127.0.0.1
```

Open `http://127.0.0.1:8000`.

*Note:* If Chrome DevTools is open on `127.0.0.1`, Chrome may log a CSP block for `/.well-known/appspecific/com.chrome.devtools.json`. That's DevTools probing for its own workspace config, not an app request — filter `-com.chrome.devtools.json` in Console while testing.

## Privacy & CSP

LinkSieve sets a Content Security Policy in `index.html`:

`default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none';`

No network requests are made. The only value written to `localStorage` is your theme choice (`linksieve-theme`). Recent URL checks (up to 8) live in memory and clear on refresh.

## Limits

- URL risk scoring is heuristic only — it does not check live threat feeds, DNS records, or redirects behind shorteners.
- Entropy estimates come from character pool size assuming roughly 10 billion guesses/sec, not dictionary or pattern checks.
- Local JWT signature verification supports HS256 only; asymmetric algorithms (`RS*`, `ES*`, `PS*`, `EdDSA`) are decode-only.
