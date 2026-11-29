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

const lower = (list: string[]) => list.map((s) => s.toLowerCase());
const check = (id: string, title: string, status: Check["status"], score: number, message: string): Check => ({ id, category: "csp", title, status, score, message });

/** Weaknesses in an enforced Content-Security-Policy. */
export function analyzeCsp(value: string): Check[] {
  const d = parseCsp(value);
  const out: Check[] = [];
  const scriptSrc = d.get("script-src") ?? d.get("default-src");

  if (!scriptSrc) {
    out.push(check("csp-no-script-src", "CSP script sources", "fail", -20, "No script-src or default-src: the policy doesn't restrict scripts at all."));
  } else {
    const s = lower(scriptSrc);
    const hasNonceOrHash = s.some((x) => /^'(nonce|sha256|sha384|sha512)-/.test(x));
    const strictDynamic = s.includes("'strict-dynamic'");
    if (s.includes("'unsafe-inline'") && !hasNonceOrHash && !strictDynamic) {
      out.push(check("csp-unsafe-inline", "CSP inline scripts", "fail", -20, "script-src allows 'unsafe-inline', so injected inline scripts run (XSS). Use nonces or hashes."));
    }
    const wide = s.filter((x) => x === "*" || x === "http:" || x === "https:" || x === "data:" || x === "blob:");
    if (wide.length && !strictDynamic) {
      out.push(check("csp-wide-sources", "CSP script origins", "fail", -20, `script-src allows ${wide.join(", ")}: scripts can load from almost anywhere.`));
    }
    if (s.includes("'unsafe-eval'")) {
      out.push(check("csp-unsafe-eval", "CSP eval", "warn", -10, "script-src allows 'unsafe-eval' (eval, new Function). Remove it if your code doesn't need it."));
    }
  }

  const objectSrc = d.get("object-src") ?? d.get("default-src");
  if (!objectSrc || !lower(objectSrc).includes("'none'")) {
    out.push(check("csp-object-src", "CSP plugins", "warn", -5, "Add object-src 'none' to block plugin content (Flash, <object>, <embed>)."));
  }
  if (!d.has("base-uri")) {
    out.push(check("csp-base-uri", "CSP base-uri", "warn", -5, "Add base-uri 'self' (or 'none') so injected <base> tags can't redirect relative URLs."));
  }
  if (!out.length) out.push(check("csp", "Content-Security-Policy", "pass", 0, "Policy restricts scripts, plugins and base URLs."));
  return out;
}
