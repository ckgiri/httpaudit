import { analyzeCookies } from "./cookies.js";
import { analyzeCsp, metaCsp, parseCsp, splitPolicies } from "./csp.js";
import type { Check, DnsInfo, Hop, Recommendation, TlsInfo } from "./types.js";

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
  dns?: DnsInfo;
  /** The domain is on the browsers' HSTS preload list (hstspreload.org). */
  hstsPreloaded?: boolean;
  /** Content-Security-Policy of a second response for the same URL, to detect nonces that never change. */
  secondResponseCsp?: string;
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
  coop: "same-origin",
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
    if (i.hstsPreloaded && https) {
      out.push(c("http-redirect", "transport", "HTTP → HTTPS redirect", "pass", 0, "The domain is on the browsers' HSTS preload list, so browsers never load it over http://."));
    } else if (!last.url.startsWith("https:")) {
      out.push(c("http-redirect", "transport", "HTTP → HTTPS redirect", "fail", -20, "http:// doesn't redirect to https://, so visitors who type the bare domain stay on an insecure connection."));
    } else if (firstTarget && firstTarget.startsWith("https:") && sameHost(firstTarget, first.url)) {
      out.push(c("http-redirect", "transport", "HTTP → HTTPS redirect", "pass", 0, "http:// redirects straight to https:// on the same host."));
    } else if (firstTarget && !firstTarget.startsWith("https:")) {
      out.push(c("http-redirect", "transport", "HTTP → HTTPS redirect", "warn", -10, "http:// first redirects to another http:// address before reaching https://. Redirect to https:// on the same host in the first hop."));
    } else {
      out.push(c("http-redirect", "transport", "HTTP → HTTPS redirect", "warn", -5, "http:// redirects to https:// on a different host. Redirect to https:// on the same host first, so HSTS applies to it."));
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
  if (!value && i.hstsPreloaded) return c("hsts", "headers", "Strict-Transport-Security", "pass", 5, "The domain is on the browsers' HSTS preload list, so it's HTTPS-only even on the first visit. Keep sending the header too: the preload list expects it.");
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

/** The first token of a structured header value ("same-origin; report-to=x" → "same-origin"), or undefined when several values were sent. */
function token(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  if (value.includes(",")) return "";
  return value.split(";")[0]!.trim().toLowerCase();
}

function cspChecks(i: AnalyzeInput): Check[] {
  const h = i.headers;
  const https = i.finalUrl.startsWith("https:");
  const header = h["content-security-policy"];
  const meta = i.html ? metaCsp(i.html) : [];
  if (!header && !meta.length) {
    if (h["content-security-policy-report-only"]) return [c("csp", "csp", "Content-Security-Policy", "fail", -25, "Only a Report-Only policy is set: violations are reported but nothing is blocked. Switch to Content-Security-Policy once reports are clean.", h["content-security-policy-report-only"])];
    return [c("csp", "csp", "Content-Security-Policy", "fail", -25, "Missing CSP: nothing limits which scripts can run, the main defense against XSS.")];
  }
  // Header and <meta> policies are all enforced, so the strictest one decides.
  const policies = [...(header ? splitPolicies(header).map((p) => ({ p, meta: false })) : []), ...meta.flatMap((m) => splitPolicies(m).map((p) => ({ p, meta: true })))];
  const results = policies.map(({ p, meta: isMeta }) => analyzeCsp(p, { https, meta: isMeta, secondResponse: isMeta ? undefined : i.secondResponseCsp }));
  const rank = (r: Check[]) => r.reduce((s, x) => s + Math.min(0, x.score), 0) * 1000 + r.reduce((s, x) => s + Math.max(0, x.score), 0);
  const issues = results.reduce((best, r) => (rank(r) > rank(best) ? r : best));
  // Like the Observatory, a weak policy costs points once: for its worst problem. The rest are still listed.
  const worst = Math.min(0, ...issues.map((x) => x.score));
  let charged = false;
  const out = issues.map((x) => {
    if (x.score === worst && worst < 0 && !charged) {
      charged = true;
      return x;
    }
    return x.score < 0 ? { ...x, score: 0 } : x;
  });
  if (!header) out.push(c("csp-meta", "csp", "CSP in a meta tag", "info", 0, "The policy is set with a <meta> tag. frame-ancestors, sandbox and reporting only work in the HTTP header, so prefer sending it as a header."));
  return out;
}

function headerChecks(i: AnalyzeInput): Check[] {
  const h = i.headers;
  const out: Check[] = [];
  const hsts = hstsCheck(i);
  if (hsts) out.push(hsts);
  out.push(...cspChecks(i));

  // frame-ancestors only works in the header, not in a <meta> policy.
  const frameAncestors = h["content-security-policy"] ? splitPolicies(h["content-security-policy"]).some((p) => parseCsp(p).has("frame-ancestors")) : false;
  const xfo = h["x-frame-options"]?.trim();
  if (frameAncestors) out.push(c("xfo", "headers", "Clickjacking protection", "pass", 5, "CSP frame-ancestors controls who can embed the page (the modern replacement for X-Frame-Options)."));
  else if (xfo && /^(deny|sameorigin)$/i.test(xfo)) out.push(c("xfo", "headers", "Clickjacking protection", "pass", 5, `X-Frame-Options: ${xfo.toUpperCase()}.`, xfo));
  else if (xfo && /^allow-from/i.test(xfo)) out.push(c("xfo", "headers", "Clickjacking protection", "warn", 0, "X-Frame-Options ALLOW-FROM isn't supported by modern browsers, so the page can still be framed. Use CSP frame-ancestors to allow specific sites.", xfo));
  else if (xfo) out.push(c("xfo", "headers", "Clickjacking protection", "fail", -20, `X-Frame-Options "${xfo}" isn't a valid value, so browsers ignore it. Use DENY, SAMEORIGIN or CSP frame-ancestors.`, xfo));
  else out.push(c("xfo", "headers", "Clickjacking protection", "fail", -20, "No X-Frame-Options or CSP frame-ancestors: other sites can embed this page in a frame and trick users into clicking (clickjacking)."));

  const xcto = h["x-content-type-options"];
  if (xcto?.trim().toLowerCase() === "nosniff") out.push(c("xcto", "headers", "X-Content-Type-Options", "pass", 0, "nosniff stops browsers from guessing content types.", xcto));
  else if (xcto) out.push(c("xcto", "headers", "X-Content-Type-Options", "fail", -5, `"${xcto}" isn't valid; the only value is nosniff.`, xcto));
  else out.push(c("xcto", "headers", "X-Content-Type-Options", "fail", -5, "Missing X-Content-Type-Options: nosniff, so browsers may run an upload as a script."));

  out.push(referrerCheck(i));

  const coop = token(h["cross-origin-opener-policy"]);
  if (coop === "same-origin" || coop === "same-origin-allow-popups" || coop === "noopener-allow-popups") out.push(c("coop", "headers", "Cross-Origin-Opener-Policy", "pass", 10, `${coop}: other sites can't keep a handle on this window (protects against cross-window attacks).`, coop));
  else if (coop === "unsafe-none") out.push(c("coop", "headers", "Cross-Origin-Opener-Policy", "info", 0, "unsafe-none offers no isolation. same-origin (or same-origin-allow-popups for sign-in popups) isolates this window.", coop));
  else if (coop !== undefined) out.push(c("coop", "headers", "Cross-Origin-Opener-Policy", "warn", -5, `"${h["cross-origin-opener-policy"]}" isn't a valid value (send one of same-origin, same-origin-allow-popups, noopener-allow-popups, unsafe-none).`, h["cross-origin-opener-policy"]));
  else out.push(c("coop", "headers", "Cross-Origin-Opener-Policy", "info", 0, "Not set. Optional: same-origin isolates this window from pages it opens or is opened by (test sign-in popups first)."));

  const corp = token(h["cross-origin-resource-policy"]);
  if (corp === "same-origin" || corp === "same-site") out.push(c("corp", "headers", "Cross-Origin-Resource-Policy", "pass", 10, `${corp}: other sites can't load this response into their pages (protects against Spectre-style leaks).`, corp));
  else if (corp === "cross-origin") out.push(c("corp", "headers", "Cross-Origin-Resource-Policy", "info", 0, "cross-origin lets any site load this response. Right for public assets and CDNs; same-site is safer for pages.", corp));
  else if (corp !== undefined) out.push(c("corp", "headers", "Cross-Origin-Resource-Policy", "warn", -5, `"${h["cross-origin-resource-policy"]}" isn't a valid value (send same-origin, same-site or cross-origin).`, h["cross-origin-resource-policy"]));
  else out.push(c("corp", "headers", "Cross-Origin-Resource-Policy", "info", 0, "Not set. Optional: same-site stops other sites from embedding your responses. Use cross-origin on assets other sites must load (images in emails, public CDNs)."));

  const coep = token(h["cross-origin-embedder-policy"]);
  if (coep === "require-corp" || coep === "credentialless") out.push(c("coep", "headers", "Cross-Origin-Embedder-Policy", "pass", 10, `${coep}: the page only loads cross-origin resources that opt in, enabling full cross-origin isolation.`, coep));
  else if (coep === "unsafe-none") out.push(c("coep", "headers", "Cross-Origin-Embedder-Policy", "info", 0, "unsafe-none is the default and adds no isolation.", coep));
  else if (coep !== undefined) out.push(c("coep", "headers", "Cross-Origin-Embedder-Policy", "warn", -5, `"${h["cross-origin-embedder-policy"]}" isn't a valid value (send require-corp, credentialless or unsafe-none).`, h["cross-origin-embedder-policy"]));
  else out.push(c("coep", "headers", "Cross-Origin-Embedder-Policy", "info", 0, "Not set. Advanced and optional: credentialless isolates the page, but test it first, since third-party embeds may stop loading."));

  const pp = h["permissions-policy"];
  out.push(
    pp
      ? c("permissions", "headers", "Permissions-Policy", "pass", 0, "Restricts browser features (camera, microphone…).", pp)
      : c("permissions", "headers", "Permissions-Policy", "info", 0, "Not set. Optional: disable features you don't use (camera, microphone, geolocation)."),
  );

  const deprecated: string[] = [];
  const xss = h["x-xss-protection"]?.trim();
  if (xss && xss !== "0") deprecated.push(`X-XSS-Protection: ${xss} (the browser XSS filter was removed and could itself leak data; send 0 or drop it)`);
  if (h["expect-ct"]) deprecated.push("Expect-CT (obsolete since certificate transparency became mandatory)");
  if (h["public-key-pins"] || h["public-key-pins-report-only"]) deprecated.push("Public-Key-Pins (removed from browsers; a wrong pin could lock visitors out)");
  if (h["feature-policy"]) deprecated.push("Feature-Policy (replaced by Permissions-Policy)");
  if (h["p3p"]) deprecated.push("P3P (ignored by every modern browser)");
  if (deprecated.length) out.push(c("deprecated-headers", "headers", "Deprecated headers", "warn", 0, `Remove outdated headers: ${deprecated.join("; ")}.`));
  return out;
}

const REFERRER_GOOD = ["no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"];
const REFERRER_BAD = ["origin", "origin-when-cross-origin", "unsafe-url", "no-referrer-when-downgrade"];

/** The Observatory's rules: the last valid token applies; a <meta name="referrer"> counts too. */
function referrerCheck(i: AnalyzeInput): Check {
  const metaValue = i.html ? /<meta\b[^>]*name\s*=\s*["']?referrer["']?[^>]*content\s*=\s*["']([^"']+)["']/i.exec(i.html)?.[1] : undefined;
  const raw = [i.headers["referrer-policy"], metaValue].filter(Boolean).join(", ");
  if (!raw) return c("referrer", "headers", "Referrer-Policy", "warn", 0, "Not set. Browsers default to strict-origin-when-cross-origin, but set it explicitly so it doesn't depend on the browser.");
  const policy = raw
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s) => REFERRER_GOOD.includes(s) || REFERRER_BAD.includes(s))
    .pop();
  if (policy && REFERRER_GOOD.includes(policy)) return c("referrer", "headers", "Referrer-Policy", "pass", 5, `${policy}: other sites never see full URLs.`, raw);
  if (policy) return c("referrer", "headers", "Referrer-Policy", "warn", -5, `"${policy}" sends full URLs (including paths and query strings) to other sites. Use strict-origin-when-cross-origin.`, raw);
  return c("referrer", "headers", "Referrer-Policy", "warn", -5, `"${raw}" isn't a valid policy, so browsers ignore it.`, raw);
}

function corsChecks(i: AnalyzeInput): Check[] {
  const acao = i.headers["access-control-allow-origin"]?.trim();
  const creds = i.headers["access-control-allow-credentials"]?.trim().toLowerCase() === "true";
  if (i.cors?.reflected) {
    return [c("cors", "cors", "CORS", "fail", i.cors.credentials ? -50 : -25, `The site echoes back any Origin in Access-Control-Allow-Origin${i.cors.credentials ? " together with Allow-Credentials, so any website can read users' private data from it" : ", so any website can read its responses"}. Allow a fixed list of origins instead.`)];
  }
  if (acao === "*" && creds) return [c("cors", "cors", "CORS", "fail", -25, "Access-Control-Allow-Origin: * with Allow-Credentials: true is invalid and signals a misconfigured CORS setup.")];
  if (acao === "*") return [c("cors", "cors", "CORS", "info", 0, "Access-Control-Allow-Origin: * lets any site read this page. Fine for public content; avoid it on anything personalized.")];
  if (acao === "null") return [c("cors", "cors", "CORS", "fail", -25, "Access-Control-Allow-Origin: null can be sent by sandboxed iframes on any site, so it effectively allows everyone. Allow specific origins instead.")];
  return [c("cors", "cors", "CORS", "pass", 0, acao ? `Allows ${acao}.` : "No cross-origin access granted.")];
}

const SCRIPT_TAG = /<script\b[^>]*\bsrc\s*=\s*["']?([^"'\s>]+)[^>]*>/gi;
const MIXED = /<(script|iframe|img|link|source|audio|video)\b[^>]*\b(?:src|href)\s*=\s*["']?(http:\/\/[^"'\s>]+)/gi;
const INSECURE_FORM = /<form\b[^>]*\baction\s*=\s*["']?(http:\/\/[^"'\s>]+)/gi;

/** Hosting platforms where every customer gets a subdomain: each subdomain is its own site. */
const SHARED_SUFFIXES = ["vercel.app", "netlify.app", "github.io", "herokuapp.com", "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "azurewebsites.net", "azurestaticapps.net", "cloudfront.net", "onrender.com", "fly.dev", "appspot.com", "blogspot.com", "wordpress.com", "myshopify.com", "surge.sh", "glitch.me", "replit.app", "up.railway.app", "deno.dev", "amplifyapp.com", "gitlab.io", "webflow.io", "framer.app", "wixsite.com", "squarespace.com", "s3.amazonaws.com"];

/** Approximate registrable domain (example.com, example.co.uk, app.vercel.app), so a site's own subdomains count as first-party. */
export function siteOf(host: string): string {
  const labels = host.toLowerCase().split(".");
  const shared = SHARED_SUFFIXES.find((s) => host.toLowerCase().endsWith(`.${s}`));
  if (shared) return labels.slice(-(shared.split(".").length + 1)).join(".");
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
  const insecureExternal: string[] = [];
  let protectedScripts = 0;
  let insecureProtected = 0;
  for (const m of i.html.matchAll(SCRIPT_TAG)) {
    const tag = m[0];
    let url: URL;
    try {
      url = new URL(m[1]!, i.finalUrl);
    } catch {
      continue;
    }
    if (siteOf(url.hostname) === pageSite) continue;
    const hasIntegrity = /\bintegrity\s*=/i.test(tag);
    if (url.protocol === "http:") (hasIntegrity ? insecureProtected++ : insecureExternal.push(url.hostname));
    else if (hasIntegrity) protectedScripts++;
    else external.push(url.hostname);
  }
  const hostsOf = (list: string[]) => {
    const hosts = [...new Set(list)];
    return `${hosts.slice(0, 3).join(", ")}${hosts.length > 3 ? "…" : ""}`;
  };
  if (insecureExternal.length) {
    out.push(c("sri", "content", "Subresource Integrity", "fail", -50, `${insecureExternal.length} script(s) from other domains load over plain HTTP without an integrity hash (${hostsOf(insecureExternal)}). Anyone on the network can replace them. Load them over https:// with integrity hashes.`));
  } else if (insecureProtected) {
    out.push(c("sri", "content", "Subresource Integrity", "fail", -20, `${insecureProtected} script(s) from other domains have integrity hashes but load over plain HTTP. Switch them to https://.`));
  } else if (!external.length && protectedScripts) {
    out.push(c("sri", "content", "Subresource Integrity", "pass", 5, `All ${protectedScripts} script(s) from other domains carry an integrity hash.`));
  } else if (external.length) {
    out.push(c("sri", "content", "Subresource Integrity", "warn", -5, `${external.length} script(s) from other domains load without an integrity hash (${hostsOf(external)}). If that domain is compromised, its code runs on your site.`));
  }

  if (i.finalUrl.startsWith("https:")) {
    const active: string[] = [];
    const passive: string[] = [];
    for (const m of i.html.matchAll(MIXED)) {
      const tag = m[1]!.toLowerCase();
      (tag === "img" || tag === "source" || tag === "audio" || tag === "video" ? passive : active).push(m[2]!);
    }
    const forms = [...i.html.matchAll(INSECURE_FORM)].map((m) => m[1]!);
    if (active.length) out.push(c("mixed-content", "content", "Mixed content", "fail", -20, `${active.length} script, frame or stylesheet URL(s) use http:// on an https:// page; browsers block them (e.g. ${active[0]}).`));
    else if (forms.length) out.push(c("mixed-content", "content", "Mixed content", "fail", -20, `${forms.length} form(s) submit to http:// (e.g. ${forms[0]}), sending what people type unencrypted. Browsers warn before submitting.`));
    else if (passive.length) out.push(c("mixed-content", "content", "Mixed content", "warn", -5, `${passive.length} image or media URL(s) use http:// on an https:// page (e.g. ${passive[0]}).`));
  }
  return out;
}

const CHAIN_ERRORS: Record<string, string> = {
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: "the server doesn't send its intermediate certificate, so some browsers and apps can't verify it. Serve the full chain (fullchain.pem).",
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: "the server doesn't send its intermediate certificate, so some browsers and apps can't verify it. Serve the full chain (fullchain.pem).",
  DEPTH_ZERO_SELF_SIGNED_CERT: "the certificate is self-signed. Use one from a trusted authority such as Let's Encrypt.",
  SELF_SIGNED_CERT_IN_CHAIN: "the chain ends in a self-signed certificate browsers don't trust.",
  ERR_TLS_CERT_ALTNAME_INVALID: "the certificate is for a different domain name.",
  CERT_HAS_EXPIRED: "the certificate has expired.",
  CERT_NOT_YET_VALID: "the certificate isn't valid yet (check the server clock).",
};

function tlsChecks(i: AnalyzeInput): Check[] {
  const t = i.tls;
  if (!t || !i.finalUrl.startsWith("https:")) return [];
  if (!t.connected) return [c("tls", "tls", "TLS certificate", "info", 0, `Couldn't inspect the certificate: ${t.error ?? "connection failed"}.`)];
  const out: Check[] = [];
  if (t.daysLeft !== undefined && t.daysLeft < 0) out.push(c("tls", "tls", "TLS certificate", "fail", -40, `The certificate expired ${-t.daysLeft} day(s) ago (${t.validTo}). Browsers show a full-page warning.`));
  else if (!t.authorized) {
    const known = t.authorizationError ? CHAIN_ERRORS[t.authorizationError] : undefined;
    out.push(c("tls", "tls", "TLS certificate", "fail", -40, `Browsers won't trust the certificate: ${known ?? t.authorizationError ?? "unknown error"}`.replace(/([^.])$/, "$1.")));
  } else if (t.daysLeft !== undefined && t.daysLeft < 14) out.push(c("tls", "tls", "TLS certificate", "fail", -10, `The certificate expires in ${t.daysLeft} day(s) (${t.validTo}). Renew it now, or check that auto-renewal works.`));
  else if (t.daysLeft !== undefined && t.daysLeft < 30) out.push(c("tls", "tls", "TLS certificate", "warn", 0, `The certificate expires in ${t.daysLeft} days (${t.validTo}).`));
  else out.push(c("tls", "tls", "TLS certificate", "pass", 0, `Valid and trusted${t.daysLeft !== undefined ? `, expires in ${t.daysLeft} days` : ""}${t.issuer ? ` (${t.issuer})` : ""}.`));

  if (t.protocol && /^(SSLv|TLSv1(\.1)?$)/.test(t.protocol)) out.push(c("tls-protocol", "tls", "TLS version", "fail", -20, `${t.protocol} is obsolete and insecure. Allow TLS 1.2 and 1.3 only.`));
  else if (t.protocol === "TLSv1.2") out.push(c("tls-protocol", "tls", "TLS version", "pass", 0, "TLSv1.2. Enable TLS 1.3 too: it's faster (one fewer round trip) and drops weak options."));
  else if (t.protocol) out.push(c("tls-protocol", "tls", "TLS version", "pass", 0, `${t.protocol}.`));

  if (t.legacyProtocols?.length) out.push(c("tls-legacy", "tls", "Legacy TLS versions", "warn", 0, `The server still accepts ${t.legacyProtocols.join(" and ")} from clients that ask for it. These are retired (RFC 8996); turn them off and keep TLS 1.2 and 1.3.`));
  else if (t.legacyProtocols) out.push(c("tls-legacy", "tls", "Legacy TLS versions", "pass", 0, "TLS 1.0 and 1.1 are switched off."));

  if (t.keyType && t.keyBits) {
    const weak = (t.keyType === "RSA" && t.keyBits < 2048) || (t.keyType === "EC" && t.keyBits < 256);
    out.push(weak ? c("tls-key", "tls", "Certificate key", "fail", -20, `${t.keyType} ${t.keyBits}-bit keys are too weak. Use RSA 2048+ or ECDSA P-256.`) : c("tls-key", "tls", "Certificate key", "pass", 0, `${t.keyType} ${t.keyBits}-bit.`));
  }
  return out;
}

function disclosureChecks(i: AnalyzeInput): Check[] {
  const out: Check[] = [];
  const server = i.headers["server"];
  const leaks = [server && /\d/.test(server) ? `Server: ${server}` : "", ...["x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"].filter((k) => i.headers[k]).map((k) => `${k.replace(/(^|-)([a-z])/g, (_, d: string, l: string) => d + l.toUpperCase())}: ${i.headers[k]}`)].filter(Boolean);
  if (leaks.length) out.push(c("disclosure", "disclosure", "Software versions", "warn", 0, `Headers reveal your software (${leaks.join("; ")}), which helps attackers find known vulnerabilities. Remove or shorten them.`));
  if (i.securityTxt) {
    const now = i.now ?? Date.now();
    if (!i.securityTxt.found) out.push(c("security-txt", "disclosure", "security.txt", "info", 0, "No /.well-known/security.txt. Add one so researchers know how to report vulnerabilities (securitytxt.org)."));
    else if (!i.securityTxt.expires) out.push(c("security-txt", "disclosure", "security.txt", "warn", 0, "security.txt has a contact but no Expires field, which RFC 9116 requires. Add e.g. Expires: next year's date."));
    else if (Date.parse(i.securityTxt.expires) < now) out.push(c("security-txt", "disclosure", "security.txt", "warn", 0, `security.txt expired on ${i.securityTxt.expires.slice(0, 10)}. Update its Expires field.`));
    else out.push(c("security-txt", "disclosure", "security.txt", "pass", 0, "security.txt lists a security contact."));
  }
  return out;
}

/** DNS and email security. Reported for completeness; these don't change the grade, which stays comparable with the Observatory. */
function dnsChecks(i: AnalyzeInput): Check[] {
  const d = i.dns;
  if (!d) return [];
  const out: Check[] = [];
  if (d.caa !== undefined) {
    out.push(
      d.caa.length
        ? c("caa", "dns", "CAA records", "pass", 0, `Only these authorities may issue certificates: ${[...new Set(d.caa.map((r) => /issue(?:wild)?\s+"?([^";\s]*)/i.exec(r)?.[1]).filter(Boolean))].join(", ") || d.caa.join("; ")}.`)
        : c("caa", "dns", "CAA records", "info", 0, `No CAA record, so any certificate authority may issue certificates for ${d.domain}. Add one naming the authority you use, e.g. ${d.domain}. CAA 0 issue "letsencrypt.org".`),
    );
  }
  if (d.dnssec !== undefined) {
    out.push(d.dnssec ? c("dnssec", "dns", "DNSSEC", "pass", 0, `${d.domain}'s DNS answers are signed (DNSSEC), so they can't be forged in transit.`) : c("dnssec", "dns", "DNSSEC", "info", 0, `${d.domain} isn't signed with DNSSEC. Optional: enable it at your DNS host and registrar to stop forged DNS answers.`));
  }
  if (d.ipv6 !== undefined) {
    out.push(d.ipv6 ? c("ipv6", "dns", "IPv6", "pass", 0, "Reachable over IPv6.") : c("ipv6", "dns", "IPv6", "info", 0, "No IPv6 (AAAA) address. Not a security issue, but some networks are IPv6-first."));
  }
  if (d.spf !== undefined) {
    const spf = d.spf;
    if (!spf) out.push(c("spf", "dns", "SPF", "warn", 0, d.mx ? `No SPF record: anyone can send email pretending to be @${d.domain}. Publish a TXT record listing your mail servers, ending in -all or ~all.` : `No SPF record. If ${d.domain} never sends email, publish "v=spf1 -all" so nobody can send as it.`));
    else if (/[+?]all\b/i.test(spf) || !/all\b/i.test(spf)) out.push(c("spf", "dns", "SPF", "warn", 0, `The SPF record doesn't reject other senders (${spf}). End it with -all (or ~all).`, spf));
    else out.push(c("spf", "dns", "SPF", "pass", 0, "SPF lists the servers allowed to send this domain's email.", spf));
  }
  if (d.dmarc !== undefined) {
    const policy = d.dmarc ? /\bp\s*=\s*(\w+)/i.exec(d.dmarc)?.[1]?.toLowerCase() : undefined;
    if (!d.dmarc) out.push(c("dmarc", "dns", "DMARC", "warn", 0, `No DMARC record, so receivers don't know to reject email that fakes @${d.domain}. Start with a TXT record at _dmarc.${d.domain}: "v=DMARC1; p=none; rua=mailto:you@${d.domain}", then tighten to quarantine or reject.`));
    else if (policy === "none") out.push(c("dmarc", "dns", "DMARC", "warn", 0, "DMARC is in monitoring mode (p=none): spoofed email is reported but still delivered. Move to p=quarantine or p=reject.", d.dmarc));
    else if (policy === "quarantine" || policy === "reject") out.push(c("dmarc", "dns", "DMARC", "pass", 0, `DMARC p=${policy}: email faking this domain is ${policy === "reject" ? "rejected" : "sent to spam"}.`, d.dmarc));
    else out.push(c("dmarc", "dns", "DMARC", "warn", 0, "The DMARC record has no valid p= policy.", d.dmarc));
  }
  if (d.mx && d.mtaSts !== undefined) {
    out.push(d.mtaSts ? c("mta-sts", "dns", "MTA-STS", "pass", 0, "MTA-STS makes other mail servers use encrypted, verified connections when delivering to this domain.", d.mtaSts) : c("mta-sts", "dns", "MTA-STS", "info", 0, "No MTA-STS. Optional: it stops attackers from downgrading incoming email to unencrypted delivery."));
  }
  return out;
}

export function analyze(i: AnalyzeInput): Check[] {
  return [
    ...transportChecks(i),
    ...headerChecks(i),
    ...analyzeCookies(i.setCookies, i.finalUrl.startsWith("https:"), Boolean(i.hstsPreloaded) || /max-age\s*=\s*"?[1-9]/i.test(i.headers["strict-transport-security"] ?? "")),
    ...corsChecks(i),
    ...contentChecks(i),
    ...tlsChecks(i),
    ...disclosureChecks(i),
    ...dnsChecks(i),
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

/** Bonus points only count once a site already scores an A without them, as on the Observatory. */
export const MIN_SCORE_FOR_BONUS = 90;

/**
 * 100 minus deductions, plus bonuses when that's already 90 or more, floored at 0, graded like the
 * MDN HTTP Observatory (A+ from 100). Scores can exceed 100 when bonuses apply, as they do on the Observatory.
 */
export function score(checks: Check[]): { score: number; grade: string } {
  const penalties = checks.reduce((s, x) => s + Math.min(0, x.score), 0);
  const bonuses = checks.reduce((s, x) => s + Math.max(0, x.score), 0);
  const base = 100 + penalties;
  const value = Math.max(0, base >= MIN_SCORE_FOR_BONUS ? base + bonuses : base);
  return { score: value, grade: GRADES.find(([min]) => value >= min)?.[1] ?? "F" };
}

export const GRADE_ORDER = ["F", "D-", "D", "D+", "C-", "C", "C+", "B-", "B", "B+", "A-", "A", "A+"];

/** Headers to add or fix, based on the failed checks. */
export function recommend(checks: Check[], headers: Record<string, string>): { recommendations: Recommendation[]; notes: string[] } {
  const bad = (id: string) => checks.some((x) => x.id === id && (x.status === "fail" || x.status === "warn"));
  const badPrefix = (prefix: string) => checks.some((x) => x.id.startsWith(prefix) && (x.status === "fail" || x.status === "warn"));
  const notSet = (id: string) => checks.some((x) => x.id === id && x.status === "info" && x.message.startsWith("Not set"));
  const recs: Recommendation[] = [];
  const notes: string[] = [];

  if (bad("hsts")) recs.push({ name: "Strict-Transport-Security", value: RECOMMENDED.hsts, note: "Drop 'preload' unless every subdomain serves HTTPS." });
  if (bad("csp") && !headers["content-security-policy"]) {
    recs.push({ name: "Content-Security-Policy-Report-Only", value: RECOMMENDED.csp, note: "A starter policy in report-only mode: check the browser console, adjust, then rename to Content-Security-Policy." });
  } else if (badPrefix("csp-")) {
    notes.push("Tighten your Content-Security-Policy: " + checks.filter((x) => x.id.startsWith("csp-") && (x.status === "fail" || x.status === "warn")).map((x) => x.message).join(" "));
  }
  if (bad("xfo")) recs.push({ name: "X-Frame-Options", value: RECOMMENDED.xfo });
  if (bad("xcto")) recs.push({ name: "X-Content-Type-Options", value: RECOMMENDED.xcto });
  if (bad("referrer")) recs.push({ name: "Referrer-Policy", value: RECOMMENDED.referrer });
  if (notSet("permissions")) recs.push({ name: "Permissions-Policy", value: RECOMMENDED.permissions, note: "Allow any feature your site uses, e.g. geolocation=(self)." });
  if (notSet("coop") || bad("coop")) recs.push({ name: "Cross-Origin-Opener-Policy", value: RECOMMENDED.coop, note: "Use same-origin-allow-popups if you open sign-in or payment popups." });
  if (bad("deprecated-headers") && headers["x-xss-protection"] && headers["x-xss-protection"].trim() !== "0") recs.push({ name: "X-XSS-Protection", value: "0", note: "Turns off the removed browser XSS filter; or delete the header." });

  if (bad("https") || bad("http-redirect")) notes.push("Redirect all http:// requests to https:// on the same host with a 301.");
  if (checks.some((x) => x.id.startsWith("cookies-") && x.score < 0)) notes.push("Set cookies with Secure; HttpOnly; SameSite=Lax (in your framework's session or cookie options).");
  if (bad("cors")) notes.push("Return Access-Control-Allow-Origin only for an allow-list of trusted origins; never echo the request's Origin blindly.");
  if (bad("disclosure")) notes.push("Hide version headers (Nginx: server_tokens off; Express: app.disable('x-powered-by'); Next.js: poweredByHeader: false).");
  if (bad("deprecated-headers")) notes.push(checks.find((x) => x.id === "deprecated-headers")!.message);
  if (bad("tls-legacy")) notes.push("Disable TLS 1.0 and 1.1 (Nginx: ssl_protocols TLSv1.2 TLSv1.3; on a CDN, set the minimum TLS version to 1.2).");
  for (const id of ["spf", "dmarc"]) if (bad(id)) notes.push(checks.find((x) => x.id === id)!.message);
  return { recommendations: recs, notes };
}
