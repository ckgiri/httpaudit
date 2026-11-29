import { analyzeCookies } from "./cookies.js";
import { analyzeCsp, parseCsp } from "./csp.js";
import type { Check, Hop, Recommendation, TlsInfo } from "./types.js";

export interface AnalyzeInput {
  url: string;
  finalUrl: string;
  /** Lowercase header names. */
  headers: Record<string, string>;
  setCookies: string[];
  redirects: Hop[];
  /** Redirect chain from the http:// version, when scanning an https:// site. */
  httpRedirects?: Hop[];
  httpError?: string;
  html?: string;
  cors?: { reflected: boolean; credentials: boolean };
  securityTxt?: { found: boolean; expires?: string };
  tls?: TlsInfo;
  /** The domain is on the browsers' HSTS preload list (hstspreload.org). */
  hstsPreloaded?: boolean;
  /** Current time, for tests. */
  now?: number;
}

const SIX_MONTHS = 15_552_000;
const ONE_YEAR = 31_536_000;

export const RECOMMENDED = {
  hsts: "max-age=63072000; includeSubDomains; preload",
  csp: "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'",
  xcto: "nosniff",
  xfo: "SAMEORIGIN",
  referrer: "strict-origin-when-cross-origin",
  permissions: "camera=(), microphone=(), geolocation=(), payment=()",
};

function c(id: string, category: Check["category"], title: string, status: Check["status"], score: number, message: string, value?: string): Check {
  return value === undefined ? { id, category, title, status, score, message } : { id, category, title, status, score, message, value };
}

function sameHost(a: string, b: string): boolean {
  try {
    return new URL(a).hostname === new URL(b).hostname;
  } catch {
    return false;
  }
}

function transportChecks(i: AnalyzeInput): Check[] {
  const out: Check[] = [];
  const https = i.finalUrl.startsWith("https:");
  out.push(
    https
      ? c("https", "transport", "HTTPS", "pass", 0, "Served over HTTPS.")
      : c("https", "transport", "HTTPS", "fail", -40, "The site is served over plain HTTP: traffic can be read and changed in transit."),
  );

  const chain = i.httpRedirects ?? (i.url.startsWith("http:") ? i.redirects : undefined);
  if (chain && chain.length) {
    const first = chain[0]!;
    const last = chain[chain.length - 1]!;
    const firstTarget = first.location ? new URL(first.location, first.url).toString() : undefined;
    if (!last.url.startsWith("https:")) {
      out.push(c("http-redirect", "transport", "HTTP → HTTPS redirect", "fail", -20, "http:// doesn't redirect to https://, so visitors who type the bare domain stay on an insecure connection."));
    } else if (firstTarget && firstTarget.startsWith("https:") && sameHost(firstTarget, first.url)) {
      out.push(c("http-redirect", "transport", "HTTP → HTTPS redirect", "pass", 0, "http:// redirects straight to https:// on the same host."));
    } else {
      out.push(c("http-redirect", "transport", "HTTP → HTTPS redirect", "warn", -5, "http:// reaches https:// only after a detour (another host or extra hops). Redirect to https:// on the same host first, so HSTS can apply."));
    }
  } else if (i.httpError) {
    out.push(c("http-redirect", "transport", "HTTP → HTTPS redirect", "info", 0, `Couldn't check http://: ${i.httpError}.`));
  }

  const hops = i.redirects.length - 1;
  if (hops > 3) out.push(c("redirect-chain", "transport", "Redirect chain", "warn", 0, `${hops} redirects before the page loads. Each hop adds latency; aim for one.`));
  return out;
}

function hstsCheck(i: AnalyzeInput): Check | undefined {
  if (!i.finalUrl.startsWith("https:")) return undefined;
  const value = i.headers["strict-transport-security"];
  if (!value) return c("hsts", "headers", "Strict-Transport-Security", "fail", -20, "Missing HSTS: browsers may still try http:// first, which can be intercepted.");
  const maxAge = Number(/max-age\s*=\s*"?(\d+)/i.exec(value)?.[1] ?? NaN);
  const sub = /includesubdomains/i.test(value);
  const preload = /preload/i.test(value);
  if (!Number.isFinite(maxAge)) return c("hsts", "headers", "Strict-Transport-Security", "fail", -20, "HSTS header has no valid max-age, so browsers ignore it.", value);
  if (maxAge < SIX_MONTHS) return c("hsts", "headers", "Strict-Transport-Security", "warn", -10, `max-age is ${maxAge}s; use at least 6 months (15552000), ideally 2 years.`, value);
  const preloadReady = maxAge >= ONE_YEAR && sub && preload;
  if (i.hstsPreloaded) return c("hsts", "headers", "Strict-Transport-Security", "pass", 5, "Strong HSTS, and the domain is on the browsers' preload list: even the first visit uses HTTPS.", value);
  return c("hsts", "headers", "Strict-Transport-Security", "pass", 0, preloadReady ? "Strong HSTS, ready for the browser preload list: submit it at hstspreload.org." : `Good HSTS.${sub ? "" : " Add includeSubDomains to protect subdomains too."}`, value);
}

function headerChecks(i: AnalyzeInput): Check[] {
  const h = i.headers;
  const out: Check[] = [];
  const hsts = hstsCheck(i);
  if (hsts) out.push(hsts);

  const csp = h["content-security-policy"];
  if (csp) {
    // Like the Observatory, a weak policy costs points once: for its worst problem. The rest are still listed.
    const issues = analyzeCsp(csp);
    const worst = Math.min(0, ...issues.map((x) => x.score));
    let charged = false;
    out.push(
      ...issues.map((x) => {
        if (x.score === worst && worst < 0 && !charged) {
          charged = true;
          return x;
        }
        return { ...x, score: 0 };
      }),
    );
  }
  else if (h["content-security-policy-report-only"]) out.push(c("csp", "csp", "Content-Security-Policy", "fail", -25, "Only a Report-Only policy is set: violations are reported but nothing is blocked. Switch to Content-Security-Policy once reports are clean.", h["content-security-policy-report-only"]));
  else out.push(c("csp", "csp", "Content-Security-Policy", "fail", -25, "Missing CSP: nothing limits which scripts can run, the main defense against XSS."));

  const frameAncestors = csp ? parseCsp(csp).has("frame-ancestors") : false;
  const xfo = h["x-frame-options"];
  if (frameAncestors) out.push(c("xfo", "headers", "Clickjacking protection", "pass", 5, "CSP frame-ancestors controls who can embed the page (the modern replacement for X-Frame-Options)."));
  else if (xfo && /^(deny|sameorigin)$/i.test(xfo.trim())) out.push(c("xfo", "headers", "Clickjacking protection", "pass", 0, `X-Frame-Options: ${xfo.trim().toUpperCase()}.`, xfo));
  else if (xfo) out.push(c("xfo", "headers", "Clickjacking protection", "warn", -10, `X-Frame-Options "${xfo}" isn't supported by modern browsers. Use DENY, SAMEORIGIN or CSP frame-ancestors.`, xfo));
  else out.push(c("xfo", "headers", "Clickjacking protection", "fail", -20, "No X-Frame-Options or CSP frame-ancestors: other sites can embed this page in a frame and trick users into clicking (clickjacking)."));

  const xcto = h["x-content-type-options"];
  out.push(
    xcto?.trim().toLowerCase() === "nosniff"
      ? c("xcto", "headers", "X-Content-Type-Options", "pass", 0, "nosniff stops browsers from guessing content types.", xcto)
      : c("xcto", "headers", "X-Content-Type-Options", "fail", -5, "Missing X-Content-Type-Options: nosniff, so browsers may run an upload as a script."),
  );

  const ref = h["referrer-policy"];
  const weakRef = ref && /(^|,)\s*(unsafe-url|no-referrer-when-downgrade)\s*$/i.test(ref);
  if (!ref) out.push(c("referrer", "headers", "Referrer-Policy", "warn", 0, "Not set. Browsers default to strict-origin-when-cross-origin, but set it explicitly so it doesn't depend on the browser."));
  else if (weakRef) out.push(c("referrer", "headers", "Referrer-Policy", "warn", -5, `"${ref}" sends full URLs (including paths and query strings) to other sites.`, ref));
  else if (/(^|,)\s*(no-referrer|same-origin|strict-origin|strict-origin-when-cross-origin)\s*$/i.test(ref)) out.push(c("referrer", "headers", "Referrer-Policy", "pass", 5, `${ref}: other sites never see full URLs.`, ref));
  else out.push(c("referrer", "headers", "Referrer-Policy", "pass", 0, `${ref}.`, ref));

  const coop = h["cross-origin-opener-policy"]?.split(";")[0]!.trim().toLowerCase(); // ignore report-to=… parameters
  if (coop === "same-origin" || coop === "same-origin-allow-popups") out.push(c("coop", "headers", "Cross-Origin-Opener-Policy", "pass", 10, `${coop}: other sites can't keep a handle on this window (protects against cross-window attacks).`, coop));
  else out.push(c("coop", "headers", "Cross-Origin-Opener-Policy", "info", 0, coop ? `"${coop}" offers no isolation.` : "Not set. Optional: same-origin isolates this window from pages it opens or is opened by (test sign-in popups first)."));

  const pp = h["permissions-policy"];
  out.push(
    pp
      ? c("permissions", "headers", "Permissions-Policy", "pass", 0, "Restricts browser features (camera, microphone…).", pp)
      : c("permissions", "headers", "Permissions-Policy", "info", 0, "Not set. Optional: disable features you don't use (camera, microphone, geolocation)."),
  );
  return out;
}

function corsChecks(i: AnalyzeInput): Check[] {
  const acao = i.headers["access-control-allow-origin"]?.trim();
  const creds = i.headers["access-control-allow-credentials"]?.trim().toLowerCase() === "true";
  if (i.cors?.reflected) {
    return [c("cors", "cors", "CORS", "fail", i.cors.credentials ? -50 : -25, `The site echoes back any Origin in Access-Control-Allow-Origin${i.cors.credentials ? " together with Allow-Credentials, so any website can read users' private data from it" : ", so any website can read its responses"}. Allow a fixed list of origins instead.`)];
  }
  if (acao === "*" && creds) return [c("cors", "cors", "CORS", "fail", -25, "Access-Control-Allow-Origin: * with Allow-Credentials: true is invalid and signals a misconfigured CORS setup.")];
  if (acao === "*") return [c("cors", "cors", "CORS", "info", 0, "Access-Control-Allow-Origin: * lets any site read this page. Fine for public content; avoid it on anything personalized.")];
  return [c("cors", "cors", "CORS", "pass", 0, acao ? `Allows ${acao}.` : "No cross-origin access granted.")];
}

const SCRIPT_TAG = /<script\b[^>]*\bsrc\s*=\s*["']?([^"'\s>]+)[^>]*>/gi;
const MIXED = /<(script|iframe|img|link|source|audio|video)\b[^>]*\b(?:src|href)\s*=\s*["']?(http:\/\/[^"'\s>]+)/gi;

/** Approximate registrable domain (example.com, example.co.uk), so a site's own subdomains count as first-party. */
export function siteOf(host: string): string {
  const labels = host.toLowerCase().split(".");
  if (labels.length <= 2) return labels.join(".");
  const secondLevel = labels[labels.length - 2]!;
  const take = labels[labels.length - 1]!.length === 2 && ["co", "com", "net", "org", "gov", "ac", "edu", "ne", "or"].includes(secondLevel) ? 3 : 2;
  return labels.slice(-take).join(".");
}

function contentChecks(i: AnalyzeInput): Check[] {
  if (!i.html) return [];
  const out: Check[] = [];
  const pageSite = siteOf(new URL(i.finalUrl).hostname);

  const external: string[] = [];
  let protectedScripts = 0;
  for (const m of i.html.matchAll(SCRIPT_TAG)) {
    const tag = m[0];
    const src = m[1]!;
    let host: string;
    try {
      host = new URL(src, i.finalUrl).hostname;
    } catch {
      continue;
    }
    if (siteOf(host) === pageSite) continue;
    if (/\bintegrity\s*=/i.test(tag)) protectedScripts++;
    else external.push(host);
  }
  if (!external.length && protectedScripts) {
    out.push(c("sri", "content", "Subresource Integrity", "pass", 5, `All ${protectedScripts} script(s) from other domains carry an integrity hash.`));
  } else if (external.length) {
    const hosts = [...new Set(external)];
    out.push(c("sri", "content", "Subresource Integrity", "warn", -5, `${external.length} script(s) from other domains load without an integrity hash (${hosts.slice(0, 3).join(", ")}${hosts.length > 3 ? "…" : ""}). If that domain is compromised, its code runs on your site.`));
  }

  if (i.finalUrl.startsWith("https:")) {
    const active: string[] = [];
    const passive: string[] = [];
    for (const m of i.html.matchAll(MIXED)) {
      const tag = m[1]!.toLowerCase();
      (tag === "img" || tag === "source" || tag === "audio" || tag === "video" ? passive : active).push(m[2]!);
    }
    if (active.length) out.push(c("mixed-content", "content", "Mixed content", "fail", -20, `${active.length} script, frame or stylesheet URL(s) use http:// on an https:// page; browsers block them (e.g. ${active[0]}).`));
    else if (passive.length) out.push(c("mixed-content", "content", "Mixed content", "warn", -5, `${passive.length} image or media URL(s) use http:// on an https:// page (e.g. ${passive[0]}).`));
  }
  return out;
}

function tlsChecks(i: AnalyzeInput): Check[] {
  const t = i.tls;
  if (!t || !i.finalUrl.startsWith("https:")) return [];
  if (!t.connected) return [c("tls", "tls", "TLS certificate", "info", 0, `Couldn't inspect the certificate: ${t.error ?? "connection failed"}.`)];
  const out: Check[] = [];
  if (t.daysLeft !== undefined && t.daysLeft < 0) out.push(c("tls", "tls", "TLS certificate", "fail", -40, `The certificate expired ${-t.daysLeft} day(s) ago (${t.validTo}). Browsers show a full-page warning.`));
  else if (!t.authorized) out.push(c("tls", "tls", "TLS certificate", "fail", -40, `Browsers won't trust the certificate: ${t.authorizationError ?? "unknown error"}.`));
  else if (t.daysLeft !== undefined && t.daysLeft < 14) out.push(c("tls", "tls", "TLS certificate", "fail", -10, `The certificate expires in ${t.daysLeft} day(s) (${t.validTo}). Renew it now, or check that auto-renewal works.`));
  else if (t.daysLeft !== undefined && t.daysLeft < 30) out.push(c("tls", "tls", "TLS certificate", "warn", 0, `The certificate expires in ${t.daysLeft} days (${t.validTo}).`));
  else out.push(c("tls", "tls", "TLS certificate", "pass", 0, `Valid and trusted${t.daysLeft !== undefined ? `, expires in ${t.daysLeft} days` : ""}${t.issuer ? ` (${t.issuer})` : ""}.`));
  if (t.protocol && /^(SSLv|TLSv1(\.1)?$)/.test(t.protocol)) out.push(c("tls-protocol", "tls", "TLS version", "fail", -20, `${t.protocol} is obsolete and insecure. Allow TLS 1.2 and 1.3 only.`));
  else if (t.protocol) out.push(c("tls-protocol", "tls", "TLS version", "pass", 0, `${t.protocol}.`));
  return out;
}

function disclosureChecks(i: AnalyzeInput): Check[] {
  const out: Check[] = [];
  const server = i.headers["server"];
  const powered = i.headers["x-powered-by"];
  const leaks = [server && /\d/.test(server) ? `Server: ${server}` : "", powered ? `X-Powered-By: ${powered}` : ""].filter(Boolean);
  if (leaks.length) out.push(c("disclosure", "disclosure", "Software versions", "warn", 0, `Headers reveal your software (${leaks.join("; ")}), which helps attackers find known vulnerabilities. Remove or shorten them.`));
  if (i.securityTxt) {
    if (!i.securityTxt.found) out.push(c("security-txt", "disclosure", "security.txt", "info", 0, "No /.well-known/security.txt. Add one so researchers know how to report vulnerabilities (securitytxt.org)."));
    else if (i.securityTxt.expires && Date.parse(i.securityTxt.expires) < (i.now ?? Date.now())) out.push(c("security-txt", "disclosure", "security.txt", "warn", 0, `security.txt expired on ${i.securityTxt.expires.slice(0, 10)}. Update its Expires field.`));
    else out.push(c("security-txt", "disclosure", "security.txt", "pass", 0, "security.txt lists a security contact."));
  }
  return out;
}

export function analyze(i: AnalyzeInput): Check[] {
  return [
    ...transportChecks(i),
    ...headerChecks(i),
    ...analyzeCookies(i.setCookies, i.finalUrl.startsWith("https:"), /max-age\s*=\s*"?[1-9]/i.test(i.headers["strict-transport-security"] ?? "")),
    ...corsChecks(i),
    ...contentChecks(i),
    ...tlsChecks(i),
    ...disclosureChecks(i),
  ];
}

const GRADES: Array<[number, string]> = [
  [100, "A+"],
  [90, "A"],
  [85, "A-"],
  [80, "B+"],
  [70, "B"],
  [65, "B-"],
  [60, "C+"],
  [50, "C"],
  [45, "C-"],
  [40, "D+"],
  [30, "D"],
  [25, "D-"],
];

/**
 * 100 plus bonuses and minus deductions, floored at 0, graded like the MDN HTTP Observatory
 * (A+ from 100). Scores can exceed 100 when bonuses apply, as they do on the Observatory.
 */
export function score(checks: Check[]): { score: number; grade: string } {
  const value = Math.max(0, 100 + checks.reduce((s, x) => s + x.score, 0));
  return { score: value, grade: GRADES.find(([min]) => value >= min)?.[1] ?? "F" };
}

export const GRADE_ORDER = ["F", "D-", "D", "D+", "C-", "C", "C+", "B-", "B", "B+", "A-", "A", "A+"];

/** Headers to add or fix, based on the failed checks. */
export function recommend(checks: Check[], headers: Record<string, string>): { recommendations: Recommendation[]; notes: string[] } {
  const bad = (id: string) => checks.some((x) => x.id === id && (x.status === "fail" || x.status === "warn"));
  const badPrefix = (prefix: string) => checks.some((x) => x.id.startsWith(prefix) && (x.status === "fail" || x.status === "warn"));
  const recs: Recommendation[] = [];
  const notes: string[] = [];

  if (bad("hsts")) recs.push({ name: "Strict-Transport-Security", value: RECOMMENDED.hsts, note: "Drop 'preload' unless every subdomain serves HTTPS." });
  if (bad("csp") && !headers["content-security-policy"]) {
    recs.push({ name: "Content-Security-Policy-Report-Only", value: RECOMMENDED.csp, note: "A starter policy in report-only mode: check the browser console, adjust, then rename to Content-Security-Policy." });
  } else if (badPrefix("csp-")) {
    notes.push("Tighten your Content-Security-Policy: " + checks.filter((x) => x.id.startsWith("csp-") && x.status !== "pass").map((x) => x.message).join(" "));
  }
  if (bad("xfo")) recs.push({ name: "X-Frame-Options", value: RECOMMENDED.xfo });
  if (bad("xcto")) recs.push({ name: "X-Content-Type-Options", value: RECOMMENDED.xcto });
  if (bad("referrer")) recs.push({ name: "Referrer-Policy", value: RECOMMENDED.referrer });
  if (checks.some((x) => x.id === "permissions" && x.status === "info")) recs.push({ name: "Permissions-Policy", value: RECOMMENDED.permissions, note: "Allow any feature your site uses, e.g. geolocation=(self)." });

  if (bad("https") || bad("http-redirect")) notes.push("Redirect all http:// requests to https:// on the same host with a 301.");
  if (checks.some((x) => x.id.startsWith("cookies-") && x.score < 0)) notes.push("Set cookies with Secure; HttpOnly; SameSite=Lax (in your framework's session or cookie options).");
  if (bad("cors")) notes.push("Return Access-Control-Allow-Origin only for an allow-list of trusted origins; never echo the request's Origin blindly.");
  if (bad("disclosure")) notes.push("Hide version headers (Nginx: server_tokens off; Express: app.disable('x-powered-by'); Next.js: poweredByHeader: false).");
  return { recommendations: recs, notes };
}
