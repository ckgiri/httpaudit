import type { Check } from "./types.js";

/** Directive name → source list. The first occurrence of a directive wins, as in browsers. */
export function parseCsp(value: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const part of value.split(";")) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    const name = tokens[0]!.toLowerCase();
    if (!out.has(name)) out.set(name, tokens.slice(1));
  }
  return out;
}

/** Several policies can arrive comma-joined (multiple headers) and browsers enforce every one of them. */
export function splitPolicies(value: string): string[] {
  return value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

// The same definitions as the MDN HTTP Observatory, so grades line up.
const BROAD = ["ftp:", "http:", "https:", "*", "http://*", "http://*.*", "https://*", "https://*.*"];
const UNSAFE_INLINE = ["'unsafe-inline'", "data:"];
const PASSIVE = ["img-src", "media-src"];
const NONCE_OR_HASH = /^'(nonce|sha256|sha384|sha512)-/;
const DEPRECATED = ["block-all-mixed-content", "plugin-types", "referrer", "reflected-xss", "prefetch-src", "disown-opener", "navigate-to"];
/** Directives that have no effect in a <meta> tag. */
const HEADER_ONLY = ["frame-ancestors", "report-uri", "sandbox"];

/**
 * Script hosts that serve so many libraries (including old AngularJS and JSONP endpoints) that allow-listing the whole
 * host lets attackers run code despite the policy. From Google's CSP Evaluator research.
 */
const BYPASS_HOSTS = [/^cdnjs\.cloudflare\.com$/, /^cdn\.jsdelivr\.net$/, /^unpkg\.com$/, /^ajax\.googleapis\.com$/, /^(\*\.)?googleapis\.com$/, /^(www|\*)\.google\.com$/, /^(\*\.)?appspot\.com$/, /^(\*\.)?firebaseapp\.com$/, /^(\*\.)?herokuapp\.com$/];

const lower = (list: string[]) => list.map((s) => s.toLowerCase());
const check = (id: string, title: string, status: Check["status"], score: number, message: string, value?: string): Check =>
  value === undefined ? { id, category: "csp", title, status, score, message } : { id, category: "csp", title, status, score, message, value };

function hostOf(source: string): { host: string; path: string } | undefined {
  const m = /^(?:[a-z][a-z0-9+.-]*:\/\/)?([^/:'"]+)(?::\d+|:\*)?(\/[^\s]*)?$/i.exec(source);
  if (!m || source.startsWith("'") || /:$/.test(source)) return undefined;
  return { host: m[1]!.toLowerCase(), path: m[2] ?? "" };
}

export function noncesOf(value: string | undefined): string[] {
  return value ? [...value.matchAll(/'nonce-([^']+)'/gi)].map((m) => m[1]!) : [];
}

export interface CspOptions {
  /** The page is served over https:// (http: sources then count as insecure). */
  https?: boolean;
  /** The policy came from a <meta http-equiv> tag, where frame-ancestors and report-uri are ignored. */
  meta?: boolean;
  /** The Content-Security-Policy of a second response for the same page, to spot nonces that never change. */
  secondResponse?: string;
}

/** Weaknesses in one enforced Content-Security-Policy. Scores follow the Observatory; checks scored 0 are advice. */
function analyzeOne(value: string, o: CspOptions): Check[] {
  const d = parseCsp(value);
  if (o.meta) for (const k of HEADER_ONLY) d.delete(k);
  const out: Check[] = [];
  const get = (k: string) => (d.has(k) ? lower(d.get(k)!) : undefined);
  const def = get("default-src");
  let script = get("script-src") ?? def ?? ["*"];
  let style = get("style-src") ?? def ?? ["*"];
  const object = get("object-src") ?? def ?? ["*"];
  const hasNonceOrHash = (l: string[]) => l.some((x) => NONCE_OR_HASH.test(x));

  // Browsers ignore 'unsafe-inline' when a nonce or hash is present, and host lists under 'strict-dynamic'.
  if (hasNonceOrHash(script)) script = script.filter((x) => x !== "'unsafe-inline'");
  if (hasNonceOrHash(style)) style = style.filter((x) => x !== "'unsafe-inline'");
  const strictDynamic = script.includes("'strict-dynamic'");
  if (strictDynamic && hasNonceOrHash(script)) {
    script = script.filter((x) => !BROAD.some((b) => x.startsWith(b)) && x !== "'self'" && x !== "'unsafe-inline'" && !hostOf(x));
  } else if (strictDynamic) {
    out.push(check("csp-strict-dynamic", "CSP strict-dynamic", "fail", -25, "'strict-dynamic' needs a nonce or hash in script-src; without one the policy is treated as invalid."));
  }

  if (!d.has("script-src") && !d.has("default-src")) {
    out.push(check("csp-no-script-src", "CSP script sources", "fail", -20, "No script-src or default-src: the policy doesn't restrict scripts at all."));
  } else if (script.includes("'unsafe-inline'")) {
    out.push(check("csp-unsafe-inline", "CSP inline scripts", "fail", -20, "script-src allows 'unsafe-inline', so injected inline scripts run (XSS). Use nonces or hashes."));
  } else {
    const wide = script.filter((x) => BROAD.includes(x) || x === "data:");
    if (wide.length) out.push(check("csp-wide-sources", "CSP script origins", "fail", -20, `script-src allows ${wide.join(", ")}: scripts can load from almost anywhere.`));
  }
  const looseObjects = object.filter((x) => BROAD.includes(x));
  if (looseObjects.length) {
    out.push(check("csp-object-src", "CSP plugins", "fail", -20, d.has("object-src") || def ? `object-src allows ${looseObjects.join(", ")}. Use object-src 'none'.` : "Plugins (<object>, <embed>) aren't restricted: add object-src 'none' (or a default-src)."));
  }

  if (o.https) {
    const active = [...d].filter(([k]) => !PASSIVE.includes(k) && k !== "script-src").flatMap(([, v]) => lower(v));
    active.push(...script);
    const insecure = [...new Set(active.filter((x) => x.startsWith("http:") || x.startsWith("ftp:")))];
    if (insecure.length) out.push(check("csp-insecure-scheme", "CSP insecure sources", "fail", -20, `The policy allows loading over plain HTTP (${insecure.slice(0, 3).join(", ")}), which an attacker on the network can tamper with. Use https:// sources.`));
  }
  if ([...script, ...style].includes("'unsafe-eval'")) {
    out.push(check("csp-unsafe-eval", "CSP eval", "warn", -10, "The policy allows 'unsafe-eval' (eval, new Function). Remove it if your code doesn't need it."));
  }
  if (o.https) {
    const passive = PASSIVE.flatMap((k) => get(k) ?? def ?? []);
    const insecure = [...new Set(passive.filter((x) => x.startsWith("http:") || x.startsWith("ftp:")))];
    if (insecure.length) out.push(check("csp-insecure-passive", "CSP insecure media", "warn", -10, `Images or media may load over plain HTTP (${insecure.slice(0, 3).join(", ")}). Use https:// sources.`));
  }
  const looseStyles = style.filter((x) => BROAD.includes(x) || UNSAFE_INLINE.includes(x));

  // Advice that doesn't change the score.
  if (!d.has("base-uri")) out.push(check("csp-base-uri", "CSP base-uri", "warn", 0, "Add base-uri 'self' (or 'none') so an injected <base> tag can't redirect relative script URLs."));
  if (!(strictDynamic && hasNonceOrHash(script))) {
    const risky = [...new Set(script.map(hostOf).filter((h): h is { host: string; path: string } => Boolean(h) && (h!.path === "" || h!.path === "/") && BYPASS_HOSTS.some((r) => r.test(h!.host))).map((h) => h.host))];
    if (risky.length) out.push(check("csp-bypass-hosts", "CSP allow-listed CDNs", "warn", 0, `script-src allows whole CDNs (${risky.join(", ")}) that host old AngularJS and JSONP endpoints, which attackers can use to run code despite the policy. Prefer nonces with 'strict-dynamic', or allow exact file paths.`));
  }
  const nonces = noncesOf(value);
  if (nonces.some((n) => n.length < 16)) out.push(check("csp-nonce-short", "CSP nonce length", "warn", 0, "A nonce is shorter than 16 characters. Use at least 128 random bits (e.g. 16 bytes, base64-encoded)."));
  const again = noncesOf(o.secondResponse);
  if (nonces.length && again.length && nonces.some((n) => again.includes(n))) {
    out.push(check("csp-static-nonce", "CSP nonce reuse", "fail", -20, "The same nonce came back on two responses. A nonce must be new and random for every response, or an attacker can reuse it (often caused by caching the HTML)."));
  }
  const deprecated = DEPRECATED.filter((k) => d.has(k));
  if (deprecated.length) out.push(check("csp-deprecated", "CSP deprecated directives", "info", 0, `Browsers no longer support ${deprecated.join(", ")}; remove ${deprecated.length === 1 ? "it" : "them"}.`));

  if (!out.some((x) => x.score < 0)) {
    const defaultNone = def?.length === 1 && def[0] === "'none'";
    if (looseStyles.length) out.unshift(check("csp", "Content-Security-Policy", "pass", 0, `Scripts and plugins are locked down. Styles still allow ${looseStyles.join(", ")}, which is a smaller risk.`));
    else out.unshift(check("csp", "Content-Security-Policy", "pass", defaultNone ? 10 : 5, defaultNone ? "A strict policy that starts from default-src 'none': nothing loads unless allowed." : "A strict policy: no unsafe-inline, unsafe-eval or wide-open sources."));
  }
  return out;
}

/**
 * Weaknesses in an enforced Content-Security-Policy (header value, possibly several comma-joined policies).
 * Browsers enforce every policy, so the strictest one decides; that's the one reported.
 */
export function analyzeCsp(value: string, options: CspOptions = {}): Check[] {
  const results = splitPolicies(value).map((p) => analyzeOne(p, options));
  if (!results.length) return [check("csp", "Content-Security-Policy", "fail", -25, "The Content-Security-Policy header is empty.")];
  const total = (r: Check[]) => r.reduce((s, x) => s + Math.min(0, x.score), 0) * 1000 + r.reduce((s, x) => s + Math.max(0, x.score), 0);
  return results.reduce((best, r) => (total(r) > total(best) ? r : best));
}

/** Content-Security-Policy values from <meta http-equiv="Content-Security-Policy"> tags in a page. */
export function metaCsp(html: string): string[] {
  const out: string[] = [];
  for (const m of html.matchAll(/<meta\b[^>]*>/gi)) {
    const tag = m[0];
    if (!/http-equiv\s*=\s*["']?content-security-policy["'\s>]/i.test(tag)) continue;
    const content = /content\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(tag);
    const value = (content?.[1] ?? content?.[2] ?? "").replace(/&#39;|&apos;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&");
    if (value.trim()) out.push(value);
  }
  return out;
}
