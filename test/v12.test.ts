import { describe, expect, test } from "vitest";
import { analyze, analyzeCsp, metaCsp, score, siteOf, type AnalyzeInput, type Check } from "../src/index.js";

const base: AnalyzeInput = { url: "https://site.test/", finalUrl: "https://site.test/", headers: {}, setCookies: [], redirects: [{ url: "https://site.test/", status: 200 }] };
const run = (extra: Partial<AnalyzeInput>) => analyze({ ...base, ...extra, headers: { ...base.headers, ...extra.headers } });
const byId = (checks: Check[], id: string) => checks.find((c) => c.id === id);

describe("Observatory parity", () => {
  test("bonuses only count once the score is already 90+", () => {
    const fail = (points: number): Check => ({ id: "x", category: "headers", title: "", status: "fail", score: points, message: "" });
    const bonus: Check = { id: "b", category: "headers", title: "", status: "pass", score: 20, message: "" };
    expect(score([fail(-10), bonus])).toEqual({ score: 110, grade: "A+" });
    expect(score([fail(-15), bonus])).toEqual({ score: 85, grade: "A-" });
  });

  test("CORP, COEP and COOP", () => {
    const c = run({ headers: { "cross-origin-resource-policy": "same-site", "cross-origin-embedder-policy": "credentialless", "cross-origin-opener-policy": "noopener-allow-popups; report-to=\"x\"" } });
    expect(byId(c, "corp")).toMatchObject({ status: "pass", score: 10 });
    expect(byId(c, "coep")).toMatchObject({ status: "pass", score: 10 });
    expect(byId(c, "coop")).toMatchObject({ status: "pass", score: 10 });
    const bad = run({ headers: { "cross-origin-resource-policy": "same", "cross-origin-embedder-policy": "require-corp, unsafe-none", "cross-origin-opener-policy": "unsafe-none" } });
    expect(byId(bad, "corp")).toMatchObject({ status: "warn", score: -5 });
    expect(byId(bad, "coep")).toMatchObject({ status: "warn", score: -5 }); // two values sent
    expect(byId(bad, "coop")).toMatchObject({ status: "info", score: 0 });
    expect(byId(run({}), "corp")).toMatchObject({ status: "info", score: 0 });
  });

  test("Referrer-Policy: last valid token wins, origin counts as unsafe, meta tag counts", () => {
    expect(byId(run({ headers: { "referrer-policy": "unsafe-url, strict-origin" } }), "referrer")).toMatchObject({ score: 5 });
    expect(byId(run({ headers: { "referrer-policy": "origin" } }), "referrer")).toMatchObject({ status: "warn", score: -5 });
    expect(byId(run({ headers: { "referrer-policy": "nonsense" } }), "referrer")).toMatchObject({ status: "warn", score: -5 });
    expect(byId(run({ html: `<meta name="referrer" content="no-referrer">` }), "referrer")).toMatchObject({ score: 5 });
  });

  test("X-Frame-Options: DENY earns the bonus, ALLOW-FROM doesn't protect, junk is invalid", () => {
    expect(byId(run({ headers: { "x-frame-options": "DENY" } }), "xfo")).toMatchObject({ score: 5 });
    expect(byId(run({ headers: { "x-frame-options": "ALLOW-FROM https://a.test" } }), "xfo")).toMatchObject({ status: "warn", score: 0 });
    expect(byId(run({ headers: { "x-frame-options": "yes" } }), "xfo")).toMatchObject({ status: "fail", score: -20 });
  });

  test("CSP: http: sources, meta policies, the strictest of several policies", () => {
    const ids = (v: string) => analyzeCsp(v, { https: true }).map((c) => c.id);
    expect(ids("default-src 'self'; script-src 'self' http://cdn.test; base-uri 'none'")).toContain("csp-insecure-scheme");
    expect(ids("default-src 'self'; img-src http:; base-uri 'none'")).toContain("csp-insecure-passive");
    // Browsers enforce both policies, so the strict one decides.
    expect(analyzeCsp("script-src *, default-src 'self'; base-uri 'none'")[0]).toMatchObject({ id: "csp", status: "pass" });

    const html = `<head><meta http-equiv="Content-Security-Policy" content="default-src 'self'; frame-ancestors 'none'"></head>`;
    expect(metaCsp(html)).toEqual(["default-src 'self'; frame-ancestors 'none'"]);
    const checks = run({ html });
    expect(byId(checks, "csp")).toMatchObject({ status: "pass" });
    expect(byId(checks, "csp-meta")).toMatchObject({ status: "info" });
    // frame-ancestors is ignored in <meta>, so clickjacking protection is still missing.
    expect(byId(checks, "xfo")).toMatchObject({ status: "fail" });
  });
});

describe("CSP Evaluator checks", () => {
  test("allow-listed CDNs, short and reused nonces, deprecated directives", () => {
    const ids = (v: string, second?: string) => analyzeCsp(v, { https: true, secondResponse: second }).map((c) => c.id);
    expect(ids("default-src 'self'; script-src 'self' https://cdnjs.cloudflare.com; base-uri 'none'")).toContain("csp-bypass-hosts");
    expect(ids("default-src 'self'; script-src 'self' https://cdnjs.cloudflare.com/ajax/libs/vue/3.4.0/vue.min.js; base-uri 'none'")).not.toContain("csp-bypass-hosts");
    expect(ids("default-src 'self'; script-src 'nonce-abc'; base-uri 'none'")).toContain("csp-nonce-short");
    const p = "default-src 'self'; script-src 'nonce-R4nd0mR4nd0mR4nd0m'; base-uri 'none'";
    expect(ids(p, p)).toContain("csp-static-nonce");
    expect(ids(p, p.replace("R4nd0m", "Other1"))).not.toContain("csp-static-nonce");
    expect(ids("default-src 'self'; block-all-mixed-content; base-uri 'none'")).toContain("csp-deprecated");
  });
});

describe("securityheaders.com extras", () => {
  test("deprecated headers are flagged without costing points", () => {
    const c = byId(run({ headers: { "x-xss-protection": "1; mode=block", "expect-ct": "max-age=0", "feature-policy": "camera 'none'" } }), "deprecated-headers")!;
    expect(c).toMatchObject({ status: "warn", score: 0 });
    expect(c.message).toMatch(/X-XSS-Protection.*Expect-CT.*Feature-Policy/);
    expect(byId(run({ headers: { "x-xss-protection": "0" } }), "deprecated-headers")).toBeUndefined();
  });
});

describe("content and disclosure", () => {
  test("forms posting to http:// and security.txt without Expires", () => {
    expect(byId(run({ html: `<form action="http://site.test/login" method="post">` }), "mixed-content")).toMatchObject({ status: "fail", score: -20 });
    expect(byId(run({ securityTxt: { found: true } }), "security-txt")).toMatchObject({ status: "warn" });
    expect(byId(run({ headers: { "access-control-allow-origin": "null" } }), "cors")).toMatchObject({ status: "fail" });
  });
});

describe("TLS (SSL Labs style)", () => {
  const tls = { connected: true, authorized: true, protocol: "TLSv1.2", daysLeft: 60, validTo: "2027-01-01" };
  test("legacy versions, weak keys, TLS 1.3, chain errors", () => {
    const c = run({ tls: { ...tls, legacyProtocols: ["TLSv1"], keyType: "RSA", keyBits: 1024 } });
    expect(byId(c, "tls-legacy")).toMatchObject({ status: "warn", score: 0 });
    expect(byId(c, "tls-key")).toMatchObject({ status: "fail", score: -20 });
    expect(byId(c, "tls-protocol")!.message).toMatch(/Enable TLS 1.3/);
    const good = run({ tls: { ...tls, protocol: "TLSv1.3", legacyProtocols: [], keyType: "EC", keyBits: 256 } });
    expect(["tls-legacy", "tls-key"].map((id) => byId(good, id)!.status)).toEqual(["pass", "pass"]);
    const chain = run({ tls: { ...tls, authorized: false, authorizationError: "UNABLE_TO_VERIFY_LEAF_SIGNATURE" } });
    expect(byId(chain, "tls")!.message).toMatch(/intermediate certificate/);
  });
});

describe("DNS and email (internet.nl style, not graded)", () => {
  test("CAA, DNSSEC, IPv6, SPF, DMARC, MTA-STS", () => {
    const weak = run({ dns: { domain: "site.test", caa: [], dnssec: false, ipv6: false, mx: true, spf: "v=spf1 include:mail.test ?all", dmarc: "v=DMARC1; p=none", mtaSts: "" } });
    expect(Object.fromEntries(["caa", "dnssec", "ipv6", "spf", "dmarc", "mta-sts"].map((id) => [id, byId(weak, id)!.status]))).toEqual({ caa: "info", dnssec: "info", ipv6: "info", spf: "warn", dmarc: "warn", "mta-sts": "info" });
    expect(weak.filter((c) => c.category === "dns").every((c) => c.score === 0)).toBe(true);

    const strong = run({ dns: { domain: "site.test", caa: ['0 issue "letsencrypt.org"'], dnssec: true, ipv6: true, mx: true, spf: "v=spf1 mx -all", dmarc: "v=DMARC1; p=reject", mtaSts: "v=STSv1; id=1" } });
    expect(strong.filter((c) => c.category === "dns").map((c) => c.status)).toEqual(["pass", "pass", "pass", "pass", "pass", "pass"]);
    expect(byId(strong, "caa")!.message).toContain("letsencrypt.org");

    const parked = run({ dns: { domain: "site.test", mx: false, spf: "", dmarc: "" } });
    expect(byId(parked, "spf")!.message).toMatch(/v=spf1 -all/);
    // Unknown answers (DNS errors) produce no checks rather than false alarms.
    expect(run({ dns: { domain: "site.test" } }).filter((c) => c.category === "dns")).toEqual([]);
  });

  test("hosting subdomains are their own site", () => {
    expect(siteOf("myapp.vercel.app")).toBe("myapp.vercel.app");
    expect(siteOf("www.example.co.uk")).toBe("example.co.uk");
    expect(siteOf("docs.example.com")).toBe("example.com");
  });
});
