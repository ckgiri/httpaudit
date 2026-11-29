# Changelog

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
