<p align="center">
  <a href="https://httpaudit.vercel.app">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/httpaudit/httpaudit/main/docs/logo-dark.svg">
      <img src="https://raw.githubusercontent.com/httpaudit/httpaudit/main/docs/logo.svg" alt="HTTP Audit" width="300">
    </picture>
  </a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/httpaudit"><img src="https://img.shields.io/npm/v/httpaudit" alt="npm version"></a>
  <a href="https://github.com/httpaudit/httpaudit/actions/workflows/self-test.yml"><img src="https://github.com/httpaudit/httpaudit/actions/workflows/self-test.yml/badge.svg" alt="Self-test"></a>
  <a href="https://github.com/marketplace/actions/http-audit"><img src="https://img.shields.io/badge/GitHub_Action-Marketplace-2088FF?logo=githubactions&logoColor=white" alt="GitHub Action on the Marketplace"></a>
  <a href="https://github.com/httpaudit/httpaudit/blob/main/LICENSE"><img src="https://img.shields.io/npm/l/httpaudit" alt="MIT license"></a>
</p>

<p align="center"><b>Check your website's security in one command, and get the exact config to fix it.</b></p>

<p align="center">
  <a href="https://httpaudit.vercel.app"><b>Try it online</b></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#github-action">GitHub Action</a> ·
  <a href="#what-it-checks">What it checks</a> ·
  <a href="#how-it-compares">How it compares</a>
</p>

httpaudit does what Mozilla's HTTP Observatory, securityheaders.com, Google's CSP Evaluator, SSL Labs and internet.nl do, all at once. It grades your site from A+ to F, then prints paste-ready config for **Next.js, Vercel, Netlify, Nginx, Apache or Express**. Add it to CI and builds fail when security slips.

## Use it three ways

| Where | How |
|---|---|
| **Browser** | [httpaudit.vercel.app](https://httpaudit.vercel.app): no install, shareable reports, README badges, grade-drop alerts |
| **Terminal** | `npx httpaudit yoursite.com --fix nextjs` |
| **CI** | `uses: httpaudit/httpaudit@v1` ([setup](#github-action)) |

<p align="center">
  <a href="https://httpaudit.vercel.app/r/github.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/httpaudit/httpaudit.com/main/docs/report-dark.png">
      <img src="https://raw.githubusercontent.com/httpaudit/httpaudit.com/main/docs/report.png" alt="The HTTP Audit website showing a report for github.com: grade A+, score 115, 17 passed, 0 failed, 2 warnings, with a card for each check area" width="100%">
    </picture>
  </a>
</p>
<p align="center"><sub>The website. <a href="https://httpaudit.vercel.app/r/github.com">Open this report live</a>.</sub></p>

## What the CLI report looks like

<p align="center">
  <img src="https://raw.githubusercontent.com/httpaudit/httpaudit/main/docs/report.svg" alt="httpaudit report for example.com: Grade F, score 10. Failing checks for the HTTP to HTTPS redirect, HSTS, Content-Security-Policy, clickjacking protection and X-Content-Type-Options, with an explanation under each, then the headers to add" width="100%">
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
  <img src="https://raw.githubusercontent.com/httpaudit/httpaudit/main/docs/a-plus.svg" alt="httpaudit report for github.com: Grade A+, score 105. Every HTTPS, header, CORS and TLS check passes, with bonus points for CSP frame-ancestors and a strict Referrer-Policy" width="100%">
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
| **HTTPS & redirects** | HTTPS, HTTP → HTTPS redirect on the same host, redirect chains and loops, HSTS preload list | httpstatus.io |
| **Security headers** | HSTS (incl. preload readiness), X-Frame-Options / frame-ancestors, X-Content-Type-Options, Referrer-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, Cross-Origin-Embedder-Policy, Permissions-Policy, deprecated headers (X-XSS-Protection, Expect-CT, HPKP, Feature-Policy) | securityheaders.com, Observatory |
| **Content-Security-Policy** | Header and `<meta>` policies: `unsafe-inline` (nonce/hash/`strict-dynamic` aware), `unsafe-eval`, wildcard and `http:` sources, `object-src`, `base-uri`, CDN allow-lists that enable bypasses, reused or short nonces, deprecated directives, report-only policies | CSP Evaluator |
| **Cookies** | Secure, HttpOnly, SameSite, `__Host-` / `__Secure-` prefix rules | Observatory |
| **CORS** | Sends a fake Origin to see whether your site reflects it back; `*` with credentials; `null` | Observatory |
| **Page content** | Mixed content, forms posting to `http://`, third-party scripts without integrity hashes or over plain HTTP | Observatory |
| **TLS** | Certificate expiry, trust and chain, key strength, protocol version, TLS 1.3, whether TLS 1.0/1.1 are still accepted | SSL Labs |
| **Disclosure** | Server and framework version headers, security.txt (incl. required `Expires`) | |
| **DNS & email** *(not graded)* | CAA, DNSSEC, IPv6, SPF, DMARC, MTA-STS | internet.nl |

## Common tasks

| I want to… | Run |
|---|---|
| Check my site | `npx httpaudit yoursite.com` |
| Get config for my stack | `npx httpaudit yoursite.com --fix nextjs` (or `vercel`, `netlify`, `nginx`, `apache`, `express`) |
| Fail CI below a grade | `npx httpaudit yoursite.com --fail-under B` |
| Check every page in my sitemap | `npx httpaudit yoursite.com --sitemap` |
| Fail CI only when security gets worse | `npx httpaudit yoursite.com --baseline baseline.json --fail-on-regression` |
| See findings in GitHub's Security tab | `npx httpaudit yoursite.com --sarif httpaudit.sarif` |
| Check several sites | `npx httpaudit site1.com site2.com api.site3.com` |
| Post results in a PR | `npx httpaudit yoursite.com --format markdown` |
| Use the results in a script | `npx httpaudit yoursite.com --format json` |

## Check every page

```bash
npx httpaudit yoursite.com --sitemap --max-pages 100
```

httpaudit reads your sitemap (from robots.txt or `/sitemap.xml`, following sitemap indexes) and checks each page's headers, cookies and content, so you find pages that miss what the homepage has. The report ends with a table of every page and the problems they share, e.g. "Content-Security-Policy fails on 12 of 40 pages".

## Catch regressions

Save today's report as a baseline, then compare future runs with it:

```bash
npx httpaudit yoursite.com --format json --output baseline.json        # once
npx httpaudit yoursite.com --baseline baseline.json --fail-on-regression # in CI
```

Any check that gets worse (a removed header, a weaker CSP, a lower score) is listed under **Changes since baseline**, and `--fail-on-regression` fails the build. Improvements are listed too. A one-off scan can't catch "someone removed HSTS last Tuesday"; this does.

## GitHub Action

```yaml
name: Security headers
on:
  pull_request:
  schedule:
    - cron: "0 8 * * 1" # every Monday

permissions:
  contents: read
  pull-requests: write   # for the PR comment
  security-events: write # for the Security tab

jobs:
  httpaudit:
    runs-on: ubuntu-latest
    steps:
      - uses: httpaudit/httpaudit@v1
        with:
          url: https://yoursite.com
          fail-under: B
          fix: nextjs
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: httpaudit.sarif
```

The action writes the report to the job summary, posts or updates one comment on the pull request, and writes `httpaudit.sarif` so findings appear in the repository's **Security** tab.

| Input | Default | |
|---|---|---|
| `url` | (required) | Site or page; separate several with spaces |
| `fail-under` | | Fail below a grade (`B`) or score (`70`) |
| `fix` | | Add paste-ready config for a stack |
| `sitemap` | `false` | Also check every page in the sitemap |
| `max-pages` | `50` | Page limit for `sitemap` |
| `baseline` | | Path to an earlier JSON report |
| `fail-on-regression` | `false` | Fail when anything got worse than the baseline |
| `sarif` | `httpaudit.sarif` | SARIF file to write; empty to skip |
| `comment` | `true` | Comment on pull requests |
| `version` | `1` | httpaudit version to run |

To check a preview deployment, pass its URL (for example from your host's deployment output) to `url`.

## How grading works

Every site starts at 100. Problems take points away, and good practices add points back (a strict CSP, `frame-ancestors`, a strict Referrer-Policy, COOP, CORP and COEP, well-configured cookies, integrity hashes, the HSTS preload list). As on Mozilla's HTTP Observatory, bonuses only count once a site already scores 90 without them, and grades use the same bands: A+ from 100, A from 90, B from 70, and so on down to F.

httpaudit implements all 12 Observatory tests with its exact score modifiers. In our tests, 7 of 8 well-known sites got the identical grade **and** score. (The exception, google.com, is preloaded through an entry hard-coded in Chrome that hstspreload.org's API doesn't report.)

Extra checks from other tools (CSP bypasses and nonce reuse, deprecated headers, legacy TLS, DNS and email) are reported with fixes, but most don't change the score, so the grade stays comparable with the Observatory's. DNS and email checks never change the grade.

## How it compares

The free web tools are excellent, and httpaudit's checks are modelled on them. The difference is where and how you run them.

| | **httpaudit** | Mozilla HTTP Observatory | securityheaders.com | SSL Labs | CSP Evaluator | internet.nl |
|---|---|---|---|---|---|---|
| Security headers | ✅ | ✅ | ✅ | | | partial |
| Content-Security-Policy analysis | ✅ incl. bypasses and nonce reuse | ✅ | ✅ | | ✅ | |
| Cookies, CORS, mixed content | ✅ | ✅ | | | | |
| TLS and certificate | ✅ core checks | | | ✅ in depth | | ✅ |
| DNS and email (CAA, DNSSEC, SPF, DMARC) | ✅ not graded | | | | | ✅ in depth |
| A+ to F grade | ✅ Observatory scoring | ✅ | ✅ | ✅ TLS only | | percentage |
| Fixes for Next.js, Vercel, Netlify, Nginx, Apache, Express | ✅ paste-ready | general advice | general advice | | | general advice |
| Runs in CI, fails on a low grade or a regression | ✅ | | | | | |
| GitHub Action, PR comment, SARIF | ✅ | | | | | |
| Every page of a site | ✅ | one page | one page | one host | one policy | one domain |
| Staging, preview and internal sites | ✅ runs anywhere | public sites | public sites | public sites | paste a policy | public sites |

**Use httpaudit** to check everything in one run, get config you can paste, and stop regressions in CI, including on sites that aren't public yet.

**Use the others too** when you need more depth in one area: SSL Labs for every cipher suite and known TLS vulnerability, and internet.nl for email and DNS standards. A grade from a well-known public tool is also useful to show clients.

## Options

| Option | What it does |
|---|---|
| `--fix <stack>` | Prints paste-ready config: `nextjs`, `vercel`, `netlify`, `nginx`, `apache`, `express` |
| `--fail-under <grade or score>` | Exits with code 1 below a grade (`B`) or score (`70`) |
| `--sitemap` | Also checks every page in the site's sitemap |
| `--max-pages <n>` | Page limit for `--sitemap` (default 50) |
| `--baseline <file>` | Compares with an earlier `--format json` report |
| `--fail-on-regression` | Exits with code 1 if anything got worse than the baseline |
| `--format <type>` | `terminal`, `markdown`, `json` or `sarif` |
| `--output <file>` | Saves the report to a file |
| `--sarif <file>` | Also writes SARIF for GitHub code scanning |
| `--timeout <ms>` | Per-request timeout (default 15000) |

Exit codes: `0` ok · `1` below `--fail-under`, or a regression with `--fail-on-regression` · `2` error (site unreachable, bad option).

## FAQ

**Is it safe to run against any site?**
Yes. httpaudit makes a few ordinary requests: the page, its http:// version, `/.well-known/security.txt`, one request with a test Origin header, two TLS handshakes (one offering only TLS 1.0/1.1, to see whether the server still accepts them), and DNS lookups. It doesn't probe for vulnerabilities or send attack payloads. Domains are looked up on hstspreload.org and, for DNSSEC, Cloudflare's DNS-over-HTTPS resolver.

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
