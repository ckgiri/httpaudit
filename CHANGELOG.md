# Changelog

## 1.0.0

- First release.
- HTTPS and redirects: HTTP → HTTPS on the same host, redirect chains, loops.
- Security headers: HSTS (with preload readiness), X-Frame-Options / CSP frame-ancestors, X-Content-Type-Options, Referrer-Policy, Cross-Origin-Opener-Policy, Permissions-Policy.
- Content-Security-Policy analysis: unsafe-inline (nonce/hash/strict-dynamic aware), unsafe-eval, wildcard sources, object-src, base-uri, report-only policies.
- Cookies: Secure (softened under HSTS), HttpOnly and SameSite (points only for session-like cookies), __Host- / __Secure- prefixes.
- CORS reflection probe, mixed content, Subresource Integrity (subdomains of the same site count as first-party), TLS certificate and protocol, version disclosure, security.txt.
- Grades A+ to F with Observatory-style bands and weights; matched the Observatory's grade on 6 of 8 well-known sites tested.
- `--fix` for Next.js, Vercel, Netlify, Nginx, Apache and Express; `--fail-under` for CI; terminal, Markdown and JSON output.
