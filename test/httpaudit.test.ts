import { describe, expect, test } from "vitest";
import { analyzeCookies, analyzeCsp, audit, formatResults, normalizeUrl, parseCsp, renderFix, score, STACKS } from "../src/index.js";
import { belowThreshold, runCli } from "../src/run.js";
import type { Check, TlsInfo } from "../src/index.js";

const PROBE = "https://httpaudit-cors-probe.example";
const goodTls = async (): Promise<TlsInfo> => ({ connected: true, authorized: true, protocol: "TLSv1.3", issuer: "Let's Encrypt", validTo: "2027-03-01", daysLeft: 90 });
const expiringTls = async (): Promise<TlsInfo> => ({ connected: true, authorized: true, protocol: "TLSv1.2", issuer: "Some CA", validTo: "2026-12-03", daysLeft: 5 });

interface Route {
  status?: number;
  headers?: Record<string, string>;
  cookies?: string[];
  body?: string;
}

/** Fake network: routes by URL; the CORS probe (an Origin header) can be answered separately. */
function fakeFetch(routes: Record<string, Route>, cors: Record<string, Route> = {}) {
  const calls: string[] = [];
  const impl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    calls.push(url);
    const origin = (init?.headers as Record<string, string> | undefined)?.origin;
    const route = (origin && cors[url]) || routes[url];
    if (!route) throw new TypeError("fetch failed");
    const headers = new Headers(route.headers ?? {});
    for (const cookie of route.cookies ?? []) headers.append("set-cookie", cookie);
    const status = route.status ?? 200;
    return new Response(status === 204 || (status >= 300 && status < 400) ? null : (route.body ?? ""), { status, headers });
  }) as typeof fetch;
  return { impl, calls };
}

const STRONG_HEADERS = {
  "content-type": "text/html; charset=utf-8",
  "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
  "content-security-policy": "default-src 'self'; script-src 'self' 'sha256-B2yPHKaXnvFWtRChIbabYmUBFZdVfKKXHbWtWidDVF8='; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
  "cross-origin-opener-policy": "same-origin",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "camera=(), microphone=()",
  server: "nginx",
};

const strongSite = fakeFetch({
  "http://good.test/": { status: 301, headers: { location: "https://good.test/" } },
  "https://good.test/": {
    headers: STRONG_HEADERS,
    cookies: ["__Host-sid=abc; Secure; HttpOnly; SameSite=Lax; Path=/"],
    body: `<html><script src="/app.js"></script><script src="https://cdn.example.com/lib.js" integrity="sha384-x" crossorigin></script></html>`,
  },
  "https://good.test/.well-known/security.txt": { headers: { "content-type": "text/plain" }, body: "Contact: mailto:security@good.test\nExpires: 2027-12-31T00:00:00Z\n" },
});

const weakSite = fakeFetch(
  {
    "http://weak.test/": { headers: { "content-type": "text/html" }, body: "<html></html>" },
    "https://weak.test/": {
      headers: { "content-type": "text/html", server: "nginx/1.18.0", "x-powered-by": "Express" },
      cookies: ["session=abc123"],
      body: `<html><script src="https://cdn.example.com/lib.js"></script><script src="http://cdn.example.com/x.js"></script><img src="http://img.example.com/a.png"></html>`,
    },
    "https://weak.test/.well-known/security.txt": { status: 404 },
  },
  { "https://weak.test/": { headers: { "access-control-allow-origin": PROBE, "access-control-allow-credentials": "true" } } },
);

const byId = (checks: Check[], id: string) => checks.find((c) => c.id === id);

describe("CSP", () => {
  test("parse: first directive wins", () => {
    expect(parseCsp("default-src 'self'; script-src a; script-src b").get("script-src")).toEqual(["a"]);
  });

  test("weak policies", () => {
    const ids = (v: string) => analyzeCsp(v).map((c) => c.id);
    expect(ids("default-src 'self' 'unsafe-inline' 'unsafe-eval'")).toEqual(["csp-unsafe-inline", "csp-unsafe-eval", "csp-base-uri"]);
    // Like the Observatory: plugins are only a problem when nothing restricts them at all.
    expect(ids("script-src 'self'")).toEqual(["csp-object-src", "csp-base-uri"]);
    expect(ids("script-src * ; object-src 'none'; base-uri 'none'")).toEqual(["csp-wide-sources"]);
    expect(ids("img-src 'self'")).toContain("csp-no-script-src");
  });

  test("nonces or strict-dynamic make 'unsafe-inline' harmless", () => {
    expect(analyzeCsp("script-src 'self' 'unsafe-inline' 'nonce-r4nd0mR4nd0mR4nd0m'; object-src 'none'; base-uri 'self'")).toEqual([expect.objectContaining({ id: "csp", status: "pass", score: 0 })]);
    // With default-src covering styles too, a strict policy earns the Observatory's bonus.
    expect(analyzeCsp("default-src 'self'; script-src 'self' 'nonce-r4nd0mR4nd0mR4nd0m'; object-src 'none'; base-uri 'self'")[0]).toMatchObject({ id: "csp", score: 5 });
    expect(analyzeCsp("default-src 'none'; script-src 'self'; base-uri 'none'")[0]).toMatchObject({ id: "csp", score: 10 });
    expect(analyzeCsp("script-src 'strict-dynamic' 'nonce-r4nd0mR4nd0mR4nd0m' 'unsafe-inline' https:; object-src 'none'; base-uri 'self'").map((c) => c.status)).toEqual(["pass"]);
    // 'strict-dynamic' without a nonce or hash is invalid, as on the Observatory.
    expect(analyzeCsp("script-src 'strict-dynamic' https:; object-src 'none'").map((c) => c.id)).toContain("csp-strict-dynamic");
  });
});

describe("cookies", () => {
  test("missing flags, SameSite=None and prefix rules", () => {
    const checks = analyzeCookies(["a=1", "b=2; Secure; HttpOnly; SameSite=None", "__Host-c=3; Secure; Path=/app; HttpOnly; SameSite=Lax", "__Secure-d=4; HttpOnly; SameSite=Lax"], true);
    expect(checks.map((c) => [c.id, c.status])).toEqual([
      ["cookies-secure", "fail"],
      ["cookies-httponly", "warn"],
      ["cookies-samesite", "warn"],
      ["cookies-prefix", "fail"],
    ]);
    expect(byId(checks, "cookies-secure")!.message).toContain("a, __Secure-d");
    expect(byId(checks, "cookies-prefix")!.message).toContain("__Host-c, __Secure-d");
  });
  test("only session-like cookies cost points for HttpOnly and SameSite", () => {
    const tracking = analyzeCookies(["_ga=1; Secure", "theme=dark; Secure"], true);
    expect(tracking.map((c) => [c.id, c.status, c.score])).toEqual([
      ["cookies-httponly", "warn", 0],
      ["cookies-samesite", "warn", 0],
    ]);
    const session = analyzeCookies(["sessionid=x; Secure"], true);
    expect(session.map((c) => c.score)).toEqual([-5, -5]);
    expect(session[0]!.message).toMatch(/^Session cookies readable by JavaScript: sessionid|^Session cookies readable by JavaScript \(an XSS bug could steal them\): sessionid/);
  });

  test("HSTS softens a missing Secure flag", () => {
    expect(analyzeCookies(["_ga=1; HttpOnly; SameSite=Lax"], true, true)[0]).toMatchObject({ id: "cookies-secure", status: "warn", score: -5 });
    expect(analyzeCookies(["_ga=1; HttpOnly; SameSite=Lax"], true, false)[0]).toMatchObject({ id: "cookies-secure", status: "fail", score: -20 });
  });

  test("no cookies, good cookies, plain http", () => {
    expect(analyzeCookies([], true)[0]!.status).toBe("info");
    expect(analyzeCookies(["s=1; Secure; HttpOnly; SameSite=Strict"], true)[0]!.status).toBe("pass");
    expect(analyzeCookies(["s=1; HttpOnly; SameSite=Lax"], false)[0]!.status).toBe("pass"); // Secure is impossible on http
  });
});

describe("scoring", () => {
  test("grades follow the Observatory-style bands", () => {
    const at = (points: number) => score([{ id: "x", category: "headers", title: "x", status: "fail", score: points - 100, message: "" }]);
    expect(at(100).grade).toBe("A+");
    expect(at(92).grade).toBe("A");
    expect(at(72).grade).toBe("B");
    expect(at(47).grade).toBe("C-");
    expect(at(10).grade).toBe("F");
    expect(at(-50)).toEqual({ score: 0, grade: "F" });
  });
});

describe("audit", () => {
  test("a well-configured site gets A+ and no fixes", async () => {
    const r = await audit("good.test", { fetch: strongSite.impl, tls: goodTls, dns: false, now: Date.UTC(2026, 10, 28) });
    expect(r.error).toBeUndefined();
    expect(r.finalUrl).toBe("https://good.test/");
    expect(r.checks.filter((c) => c.status === "fail" || c.status === "warn")).toEqual([]);
    // 100 plus bonuses: strict CSP, frame-ancestors, strict Referrer-Policy, COOP, good cookies, integrity on external scripts.
    expect(r).toMatchObject({ score: 135, grade: "A+", recommendations: [], notes: [] });
    expect(byId(r.checks, "hsts")!.message).toMatch(/preload list/);
    expect(byId(r.checks, "http-redirect")!.status).toBe("pass");
    expect(byId(r.checks, "security-txt")!.status).toBe("pass");
    expect(byId(r.checks, "tls")!.message).toMatch(/expires in 90 days \(Let's Encrypt\)/);
    expect(strongSite.calls).toContain("https://good.test/.well-known/security.txt");
  });

  test("a badly configured site fails everything it can", async () => {
    const r = await audit("https://weak.test", { fetch: weakSite.impl, tls: expiringTls, dns: false });
    const status = Object.fromEntries(r.checks.map((c) => [c.id, c.status]));
    expect(status).toMatchObject({
      https: "pass",
      "http-redirect": "fail",
      hsts: "fail",
      csp: "fail",
      xfo: "fail",
      xcto: "fail",
      referrer: "warn",
      permissions: "info",
      "cookies-secure": "fail",
      "cookies-httponly": "warn",
      "cookies-samesite": "warn",
      cors: "fail",
      sri: "fail",
      "mixed-content": "fail",
      tls: "fail",
      disclosure: "warn",
      "security-txt": "info",
    });
    expect(byId(r.checks, "cors")!.score).toBe(-50);
    // A script over plain HTTP without integrity costs the most, as on the Observatory.
    expect(byId(r.checks, "sri")).toMatchObject({ score: -50 });
    expect(byId(r.checks, "sri")!.message).toMatch(/^1 script\(s\) from other domains load over plain HTTP/);
    expect(r).toMatchObject({ score: 0, grade: "F" });
    expect(r.recommendations.map((x) => x.name)).toEqual([
      "Strict-Transport-Security",
      "Content-Security-Policy-Report-Only",
      "X-Frame-Options",
      "X-Content-Type-Options",
      "Referrer-Policy",
      "Permissions-Policy",
      "Cross-Origin-Opener-Policy",
    ]);
    expect(r.notes.join(" ")).toMatch(/Redirect all http:\/\/ requests/);
    expect(r.notes.join(" ")).toMatch(/server_tokens off/);
  });

  test("redirect loops and unreachable sites are errors, not crashes", async () => {
    const loop = fakeFetch({ "https://loop.test/": { status: 302, headers: { location: "/a" } }, "https://loop.test/a": { status: 302, headers: { location: "/" } } });
    expect((await audit("https://loop.test/", { fetch: loop.impl, tls: goodTls, dns: false })).error).toMatch(/redirect loop/);
    const down = await audit("https://down.test/", { fetch: fakeFetch({}).impl, tls: goodTls, dns: false });
    expect(down).toMatchObject({ grade: "F", score: 0 });
    expect(down.error).toMatch(/Couldn't load https:\/\/down.test\//);
  });

  test("an HTTP-only site", async () => {
    const plain = fakeFetch({ "http://plain.test/": { headers: { "content-type": "text/plain" }, cookies: ["a=1; HttpOnly; SameSite=Lax"] } });
    const r = await audit("http://plain.test/", { fetch: plain.impl, tls: goodTls, dns: false });
    expect(byId(r.checks, "https")).toMatchObject({ status: "fail", score: -40 });
    expect(byId(r.checks, "http-redirect")!.status).toBe("fail");
    expect(byId(r.checks, "hsts")).toBeUndefined(); // HSTS only applies on https
    expect(byId(r.checks, "tls")).toBeUndefined();
  });

  test("a weak CSP costs points once, for its worst problem", async () => {
    const site = fakeFetch({
      "http://csp.test/": { status: 301, headers: { location: "https://csp.test/" } },
      "https://csp.test/": { headers: { ...STRONG_HEADERS, "content-security-policy": "default-src 'self' 'unsafe-inline' 'unsafe-eval' blob:; frame-ancestors 'none'" } },
    });
    const r = await audit("https://csp.test/", { fetch: site.impl, tls: goodTls, dns: false });
    const csp = r.checks.filter((c) => c.category === "csp");
    expect(csp.map((c) => c.id)).toEqual(["csp-unsafe-inline", "csp-unsafe-eval", "csp-base-uri"]);
    expect(csp.reduce((s, c) => s + c.score, 0)).toBe(-20);
  });

  test("subdomains of the same site are first-party for integrity checks", async () => {
    const site = fakeFetch({
      "https://www.shop.co.uk/": { headers: { "content-type": "text/html" }, body: `<script src="https://cdn.shop.co.uk/a.js"></script><script src="https://cdn.other.com/b.js"></script>` },
    });
    const r = await audit("https://www.shop.co.uk/", { fetch: site.impl, tls: goodTls, dns: false });
    expect(byId(r.checks, "sri")!.message).toMatch(/^1 script\(s\) from other domains .*cdn\.other\.com/);
  });

  test("URLs without a scheme default to https", () => {
    expect(normalizeUrl("example.com")).toBe("https://example.com/");
    expect(() => normalizeUrl("ftp://example.com")).toThrow(/Only http/);
  });
});

describe("fixes and output", () => {
  const recs = [
    { name: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains; preload" },
    { name: "Content-Security-Policy-Report-Only", value: "default-src 'self'; script-src 'self'" },
  ];

  test("paste-ready config for every stack", () => {
    for (const stack of STACKS) expect(renderFix(stack, recs)).toContain("Strict-Transport-Security");
    expect(renderFix("nextjs", recs)).toContain("async headers()");
    expect(JSON.parse(renderFix("vercel", recs)).headers[0].headers).toHaveLength(2);
    expect(renderFix("nginx", recs)).toBe(`add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;\nadd_header Content-Security-Policy-Report-Only "default-src 'self'; script-src 'self'" always;`);
    expect(renderFix("netlify", recs).split("\n")[0]).toBe("/*");
    expect(renderFix("apache", recs)).toContain('Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"');
    expect(renderFix("express", recs)).toContain('res.setHeader("Strict-Transport-Security"');
  });

  test("terminal and markdown reports", async () => {
    const r = await audit("https://weak.test", { fetch: weakSite.impl, tls: expiringTls, dns: false });
    const text = formatResults([r], "terminal", { stack: "nextjs" });
    expect(text).toMatch(/^httpaudit · https:\/\/weak.test\/ · Grade F · score 0/);
    expect(text).toMatch(/Security headers\n\s+✗ Strict-Transport-Security -20/);
    expect(text).toContain("Fix for Next.js (next.config.js)");
    expect(formatResults([r], "markdown", { stack: "nginx" })).toContain("```nginx\nadd_header Strict-Transport-Security");
    expect(formatResults([r], "terminal")).toContain("Add --fix nextjs|vercel|netlify|nginx|apache|express");
  });
});

describe("CLI", () => {
  async function cli(args: string[], fetchImpl: typeof fetch) {
    let stdout = "";
    let stderr = "";
    const code = await runCli(args, { stdout: (t) => (stdout += t), stderr: (t) => (stderr += t), color: false, audit: { fetch: fetchImpl, tls: goodTls, dns: false } });
    return { code, stdout, stderr };
  }

  test("grades gate CI with --fail-under", async () => {
    expect((await cli(["good.test", "--fail-under", "A"], strongSite.impl)).code).toBe(0);
    expect((await cli(["https://weak.test", "--fail-under", "B"], weakSite.impl)).code).toBe(1);
    expect((await cli(["https://weak.test", "--fail-under", "0"], weakSite.impl)).code).toBe(0);
    expect(belowThreshold({ score: 72, grade: "B" } as never, "b+")).toBe(true);
  });

  test("formats and errors", async () => {
    const json = await cli(["good.test", "--format", "json"], strongSite.impl);
    expect(JSON.parse(json.stdout)).toMatchObject({ grade: "A+", score: 135 });
    expect((await cli(["good.test", "--fix", "rails"], strongSite.impl)).stderr).toMatch(/--fix must be one of/);
    expect((await cli(["good.test", "--fail-under", "Z"], strongSite.impl)).code).toBe(2);
    expect((await cli(["https://down.test"], fakeFetch({}).impl)).code).toBe(2);
    expect((await cli([], strongSite.impl)).stdout).toMatch(/Usage/);
  });
});
