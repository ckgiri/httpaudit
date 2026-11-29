# httpaudit

**Check your website's security in one command, and get the exact config to fix it.**

httpaudit does what securityheaders.com, Mozilla's HTTP Observatory, CSP checkers, redirect checkers and SSL checkers do, all at once. It grades your site from A+ to F, then prints paste-ready config for **Next.js, Vercel, Netlify, Nginx, Apache or Express**. Add it to CI and builds fail when security slips.

<p align="center">
  <img src="https://raw.githubusercontent.com/ckgiri/httpaudit/main/docs/report.svg" alt="httpaudit report for example.com: Grade F, score 10. Failing checks for the HTTP to HTTPS redirect, HSTS, Content-Security-Policy, clickjacking protection and X-Content-Type-Options, with an explanation under each, then the headers to add" width="100%">
</p>

Add `--fix nextjs` and the same report ends with config you can paste:

```js
// next.config.js
const securityHeaders = [
  { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains; preload" },
  { key: "Content-Security-Policy-Report-Only", value: "default-src 'self'; script-src 'self'; …" },
  { key: "X-Frame-Options", value: "SAMEORIGIN" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
];

module.exports = {
  poweredByHeader: false,
  async headers() {
    return [{ source: "/(.*)", headers: securityHeaders }];
  },
};
```

Fix the issues, run it again, and aim for this:

<p align="center">
  <img src="https://raw.githubusercontent.com/ckgiri/httpaudit/main/docs/a-plus.svg" alt="httpaudit report for github.com: Grade A+, score 105. Every HTTPS, header, CORS and TLS check passes, with bonus points for CSP frame-ancestors and a strict Referrer-Policy" width="100%">
</p>
<p align="center"><sub>Both screenshots are real httpaudit output, regenerated with <code>npm run screenshots</code>.</sub></p>

## Quick start

```bash
npx httpaudit yoursite.com
```

No install, no account. Add `--fix <stack>` to get config you can paste.

## What it checks

| Area | Checks | Replaces |
|---|---|---|
| **HTTPS & redirects** | HTTPS, HTTP → HTTPS redirect on the same host, redirect chains and loops | httpstatus.io |
| **Security headers** | HSTS (incl. preload readiness), X-Frame-Options / frame-ancestors, X-Content-Type-Options, Referrer-Policy, Cross-Origin-Opener-Policy, Permissions-Policy | securityheaders.com |
| **Content-Security-Policy** | Every directive: `unsafe-inline` (unless nonces or hashes are used), `unsafe-eval`, wildcard sources, missing `object-src` and `base-uri`, report-only policies | CSP evaluators |
| **Cookies** | Secure, HttpOnly, SameSite, `__Host-` / `__Secure-` prefix rules | |
| **CORS** | Sends a fake Origin to see whether your site reflects it back (a serious misconfiguration) | |
| **Page content** | Mixed content, third-party scripts without integrity hashes | |
| **TLS** | Certificate expiry, trust, protocol version | SSL checkers |
| **Disclosure** | Server version headers, security.txt | |

## Common tasks

| I want to… | Run |
|---|---|
| Check my site | `npx httpaudit yoursite.com` |
| Get config for my stack | `npx httpaudit yoursite.com --fix nextjs` (or `vercel`, `netlify`, `nginx`, `apache`, `express`) |
| Fail CI below a grade | `npx httpaudit yoursite.com --fail-under B` |
| Check several sites | `npx httpaudit site1.com site2.com api.site3.com` |
| Post results in a PR | `npx httpaudit yoursite.com --format markdown` |
| Use the results in a script | `npx httpaudit yoursite.com --format json` |

### GitHub Actions

Check your production site after every deploy:

```yaml
- name: Security headers
  run: npx httpaudit https://yoursite.com --fail-under B --format markdown >> "$GITHUB_STEP_SUMMARY"
```

## How grading works

Every site starts at 100. Problems take points away, and good practices add a few back (a strict Referrer-Policy, CSP `frame-ancestors`, Cross-Origin-Opener-Policy, well-configured cookies, integrity hashes on all third-party scripts). Grades use the same bands as Mozilla's HTTP Observatory: A+ from 100, A from 90, B from 70, and so on down to F.

Weights follow the Observatory's methodology, so results are close to what it reports. In our tests, 6 of 8 well-known sites got the identical grade. They're not guaranteed to be the same: the Observatory also checks the HSTS preload list, which httpaudit doesn't do yet.

## Options

| Option | What it does |
|---|---|
| `--fix <stack>` | Prints paste-ready config: `nextjs`, `vercel`, `netlify`, `nginx`, `apache`, `express` |
| `--fail-under <grade or score>` | Exits with code 1 below a grade (`B`) or score (`70`) |
| `--format <type>` | `terminal`, `markdown` or `json` |
| `--output <file>` | Saves the report to a file |
| `--timeout <ms>` | Per-request timeout (default 15000) |

Exit codes: `0` ok · `1` below `--fail-under` · `2` error (site unreachable, bad option).

## FAQ

**Is it safe to run against any site?**
Yes. httpaudit makes a few ordinary requests: the page, its http:// version, `/.well-known/security.txt`, one request with a test Origin header, and a TLS handshake. It doesn't probe for vulnerabilities or send attack payloads.

**Why is the suggested CSP "Report-Only"?**
A strict Content-Security-Policy can break a site that loads scripts from other domains. The starter policy is report-only, so the browser logs what it *would* block without blocking anything. Adjust it until the console is clean, then rename the header to `Content-Security-Policy`.

**Why does my cookie warning cost no points?**
Only cookies that look like logins or sessions (session, sid, auth, token…) lose points for missing HttpOnly or SameSite. Analytics and preference cookies are still listed, but cost nothing, as on the Observatory.

## Use it from code

```ts
import { audit, renderFix } from "httpaudit";

const result = await audit("https://yoursite.com");
result.grade;    // "B+"
result.checks;   // every check with status, points and explanation
console.log(renderFix("nginx", result.recommendations));
```

## License

MIT
