# Changelog

## 1.2.2

- Moved to the [httpaudit](https://github.com/httpaudit) organization. The Action is now `httpaudit/httpaudit@v1`; `ckgiri/httpaudit@v1` keeps working through GitHub's redirect.
- New website: scan any site in the browser at [httpaudit.vercel.app](https://httpaudit.vercel.app), with shareable reports, badges and alerts.
- README refreshed with the logo and website screenshots.

## 1.2.0

Every check from the Mozilla HTTP Observatory, securityheaders.com, Google's CSP Evaluator, SSL Labs and internet.nl, in one scan.

- **Observatory parity:** all 12 Observatory tests with its exact score modifiers. New: Cross-Origin-Resource-Policy and Cross-Origin-Embedder-Policy (+10 each), COOP `noopener-allow-popups`, CSP bonus (+5, or +10 with `default-src 'none'`), `http:` sources in any CSP directive, CSP in `<meta>` tags, the strictest of several policies, `'strict-dynamic'` without a nonce, scripts over plain HTTP (−50), Referrer-Policy via `<meta>` and invalid values, X-Frame-Options +5 and ALLOW-FROM, HSTS preload applied even without the header, and bonuses only counting once the score is already 90+. Same grade **and score** as the Observatory on 7 of 8 well-known sites tested (google.com differs: its preload entry is hard-coded in Chrome and not reported by hstspreload.org).
- **CSP Evaluator checks:** whole-CDN allow-lists that enable bypasses (cdnjs, jsDelivr, unpkg, googleapis…), nonces that repeat across responses (−20) or are too short, deprecated directives.
- **securityheaders.com extras:** deprecated headers (X-XSS-Protection, Expect-CT, Public-Key-Pins, Feature-Policy, P3P), more version-leaking headers.
- **SSL Labs-style TLS:** whether TLS 1.0/1.1 are still accepted, TLS 1.3 support, weak RSA/EC keys, clear messages for incomplete chains, self-signed and wrong-name certificates. Servers that only speak TLS 1.0/1.1 are now described instead of reported as unreachable.
- **DNS & email (not graded):** CAA, DNSSEC, IPv6, SPF, DMARC and MTA-STS, in a new `dns` category. Reported for completeness; they don't change the grade, so it stays comparable with the Observatory. `audit(url, { dns: false })` skips them.
- Also: forms that submit to `http://`, `Access-Control-Allow-Origin: null`, security.txt without the required `Expires`.
- Hosting subdomains (`*.vercel.app`, `*.github.io`, `*.netlify.app`…) are treated as separate sites.
- Library: `inspectTls(host, port, { lookup })` accepts a custom DNS lookup (e.g. one that refuses private addresses); new exports `lookupDns`, `metaCsp`, `siteOf`, `MIN_SCORE_FOR_BONUS`, and the `DnsInfo` type.

## 1.1.0

- **GitHub Action** (`ckgiri/httpaudit@v1`): job summary, one updatable pull request comment, SARIF file, `fail-under`, `sitemap`, `baseline` and `fail-on-regression` inputs.
- **Regression checks:** `--baseline <file>` compares with an earlier JSON report and lists what got worse or better; `--fail-on-regression` fails CI on any regression.
- **SARIF output:** `--format sarif` or `--sarif <file>` alongside the normal report, for GitHub code scanning (Security tab).
- **Whole-site scans:** `--sitemap` checks every page from robots.txt or `/sitemap.xml` (sitemap indexes followed, same origin only, `--max-pages`), with a per-page table and problems shared across pages.
- **HSTS preload list:** +5 for domains on the browsers' preload list (hstspreload.org), as the Observatory gives.
- Library: `compare`, `parseBaseline`, `toSarif`, `discoverPages`, and `audit(url, { pageOnly })`.

## 1.0.0

- First release.
- HTTPS and redirects: HTTP → HTTPS on the same host, redirect chains, loops.
- Security headers: HSTS (with preload readiness), X-Frame-Options / CSP frame-ancestors, X-Content-Type-Options, Referrer-Policy, Cross-Origin-Opener-Policy, Permissions-Policy.
- Content-Security-Policy analysis: unsafe-inline (nonce/hash/strict-dynamic aware), unsafe-eval, wildcard sources, object-src, base-uri, report-only policies.
- Cookies: Secure (softened under HSTS), HttpOnly and SameSite (points only for session-like cookies), __Host- / __Secure- prefixes.
- CORS reflection probe, mixed content, Subresource Integrity (subdomains of the same site count as first-party), TLS certificate and protocol, version disclosure, security.txt.
- Grades A+ to F with Observatory-style bands and weights; matched the Observatory's grade on 6 of 8 well-known sites tested.
- `--fix` for Next.js, Vercel, Netlify, Nginx, Apache and Express; `--fail-under` for CI; terminal, Markdown and JSON output.
