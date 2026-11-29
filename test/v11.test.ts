import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { audit, compare, discoverPages, parseBaseline, toSarif } from "../src/index.js";
import { runCli } from "../src/run.js";
import type { TlsInfo } from "../src/index.js";

const goodTls = async (): Promise<TlsInfo> => ({ connected: true, authorized: true, protocol: "TLSv1.3", issuer: "Let's Encrypt", validTo: "2027-03-01", daysLeft: 90 });

interface Route {
  status?: number;
  headers?: Record<string, string>;
  body?: string;
}

function fakeFetch(routes: Record<string, Route>) {
  const calls: string[] = [];
  const impl = (async (input: string | URL | Request) => {
    const url = String(input);
    calls.push(url);
    const route = routes[url];
    if (!route) throw new TypeError("fetch failed");
    const status = route.status ?? 200;
    return new Response(status >= 300 && status < 400 ? null : (route.body ?? ""), { status, headers: route.headers ?? {} });
  }) as typeof fetch;
  return { impl, calls };
}

const GOOD = {
  "content-type": "text/html",
  "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
  "content-security-policy": "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
};
const { "content-security-policy": _csp, ...NO_CSP } = GOOD;
const { "strict-transport-security": _hsts, ...NO_HSTS } = GOOD;

function site(home: Record<string, string>, extra: Record<string, Route> = {}) {
  return fakeFetch({
    "http://s.test/": { status: 301, headers: { location: "https://s.test/" } },
    "https://s.test/": { headers: home, body: "<html></html>" },
    "https://s.test/.well-known/security.txt": { status: 404 },
    ...extra,
  });
}

describe("HSTS preload list", () => {
  test("a preloaded domain earns the bonus", async () => {
    const preloaded = site(GOOD, { "https://hstspreload.org/api/v2/status?domain=s.test": { body: JSON.stringify({ status: "preloaded" }) } });
    const r = await audit("https://s.test/", { fetch: preloaded.impl, tls: goodTls, dns: false });
    expect(r.checks.find((c) => c.id === "hsts")).toMatchObject({ score: 5, message: expect.stringMatching(/preload list/) });
    const notListed = site(GOOD, { "https://hstspreload.org/api/v2/status?domain=s.test": { body: JSON.stringify({ status: "unknown" }) } });
    expect((await audit("https://s.test/", { fetch: notListed.impl, tls: goodTls, dns: false })).checks.find((c) => c.id === "hsts")!.score).toBe(0);
  });

  test("page-only audits skip site-wide checks", async () => {
    const s = site(GOOD);
    const r = await audit("https://s.test/", { fetch: s.impl, tls: goodTls, dns: false, pageOnly: true });
    expect(s.calls.filter((u) => u.includes("security.txt") || u.startsWith("http://") || u.includes("hstspreload"))).toEqual([]);
    expect(r.checks.map((c) => c.id)).not.toEqual(expect.arrayContaining(["http-redirect"]));
    expect(r.checks.find((c) => c.id === "tls")).toBeUndefined();
  });
});

describe("baseline comparison", () => {
  test("regressions and improvements per check and score", async () => {
    const before = await audit("https://s.test/", { fetch: site(GOOD).impl, tls: goodTls, dns: false });
    const after = await audit("https://s.test/", { fetch: site(NO_CSP).impl, tls: goodTls, dns: false });
    const worse = compare([after], [before]);
    // Dropping the CSP also drops its frame-ancestors rule, so clickjacking protection regresses too.
    expect(worse.regressions.map((c) => c.id)).toEqual(["score", "csp", "xfo"]);
    expect(worse.regressions[1]).toMatchObject({ from: "pass", to: "fail", message: expect.stringMatching(/^Missing CSP/) });
    const better = compare([before], [after]);
    expect(better.regressions).toEqual([]);
    expect(better.improvements.map((c) => c.id)).toEqual(["score", "csp", "xfo"]);
    expect(compare([before], [before]).changes).toEqual([]);
  });

  test("baseline files must be httpaudit JSON", () => {
    expect(() => parseBaseline('{"hello":1}')).toThrow(/isn't httpaudit JSON/);
    expect(parseBaseline(JSON.stringify([{ url: "https://a/", finalUrl: "https://a/", checks: [] }]))).toHaveLength(1);
  });
});

describe("SARIF", () => {
  test("failed checks are errors, warnings are warnings, rules are unique", async () => {
    const r = await audit("https://s.test/", { fetch: site({ "content-type": "text/html", "referrer-policy": "unsafe-url" }).impl, tls: goodTls, dns: false });
    const sarif = JSON.parse(toSarif([r, { ...r, error: "Couldn't load https://down.test/", checks: [] }]));
    expect(sarif.version).toBe("2.1.0");
    const run = sarif.runs[0];
    expect(run.tool.driver.name).toBe("httpaudit");
    const ruleIds = run.tool.driver.rules.map((x: { id: string }) => x.id);
    expect(new Set(ruleIds).size).toBe(ruleIds.length);
    expect(run.results.find((x: { ruleId: string }) => x.ruleId === "hsts")).toMatchObject({ level: "error", locations: [{ physicalLocation: { artifactLocation: { uri: "https://s.test/" } } }] });
    expect(run.results.find((x: { ruleId: string }) => x.ruleId === "referrer")).toMatchObject({ level: "warning" });
    expect(run.results.every((x: { partialFingerprints: Record<string, string> }) => x.partialFingerprints["httpaudit/v1"]?.length === 32)).toBe(true);
    expect(run.invocations[0]).toMatchObject({ executionSuccessful: false, toolExecutionNotifications: [{ level: "error" }] });
  });
});

describe("sitemaps", () => {
  test("robots.txt → sitemap index → pages, same origin only, capped", async () => {
    const f = fakeFetch({
      "https://s.test/robots.txt": { body: "User-agent: *\nSitemap: https://s.test/sitemap-index.xml\n" },
      "https://s.test/sitemap-index.xml": { body: `<sitemapindex><sitemap><loc>https://s.test/a.xml</loc></sitemap><sitemap><loc>https://s.test/b.xml</loc></sitemap></sitemapindex>` },
      "https://s.test/a.xml": { body: `<urlset><url><loc>https://s.test/</loc></url><url><loc>https://s.test/about?x=1&amp;y=2</loc></url><url><loc>https://other.test/x</loc></url></urlset>` },
      "https://s.test/b.xml": { body: `<urlset><url><loc>https://s.test/blog</loc></url></urlset>` },
    });
    expect(await discoverPages("https://s.test/", { fetch: f.impl })).toEqual({
      sitemap: "https://s.test/sitemap-index.xml",
      pages: ["https://s.test/", "https://s.test/about?x=1&y=2", "https://s.test/blog"],
    });
    expect((await discoverPages("https://s.test/", { fetch: f.impl, maxPages: 2 })).pages).toHaveLength(2);
  });

  test("falls back to /sitemap.xml, or finds nothing", async () => {
    const f = fakeFetch({ "https://s.test/sitemap.xml": { body: "<urlset><url><loc>https://s.test/x</loc></url></urlset>" } });
    expect((await discoverPages("https://s.test/page", { fetch: f.impl })).pages).toEqual(["https://s.test/x"]);
    expect(await discoverPages("https://s.test/", { fetch: fakeFetch({}).impl })).toEqual({ sitemap: undefined, pages: [] });
  });
});

describe("CLI", () => {
  let dir: string;
  beforeAll(() => (dir = mkdtempSync(join(tmpdir(), "httpaudit-v11-"))));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  async function cli(args: string[], fetchImpl: typeof fetch) {
    let stdout = "";
    let stderr = "";
    const code = await runCli(args, { stdout: (t) => (stdout += t), stderr: (t) => (stderr += t), color: false, audit: { fetch: fetchImpl, tls: goodTls, dns: false } });
    return { code, stdout, stderr };
  }

  test("--sitemap checks every page and summarizes the site", async () => {
    const s = site(GOOD, {
      "https://s.test/robots.txt": { status: 404 },
      "https://s.test/sitemap.xml": { body: "<urlset><url><loc>https://s.test/</loc></url><url><loc>https://s.test/blog</loc></url><url><loc>https://s.test/shop</loc></url></urlset>" },
      "https://s.test/blog": { headers: NO_CSP, body: "<html></html>" },
      "https://s.test/shop": { headers: NO_CSP, body: "<html></html>" },
    });
    const r = await cli(["https://s.test/", "--sitemap"], s.impl);
    expect(r.code).toBe(0);
    expect(r.stdout).toMatch(/Pages \(3\)/);
    expect(r.stdout).toMatch(/\/blog\s+[A-F][+-]?\s+\d+\s+Content-Security-Policy/);
    expect(r.stdout).toContain("Content-Security-Policy fails on 2 of 3 pages");
    expect(JSON.parse((await cli(["https://s.test/", "--sitemap", "--format", "json"], s.impl)).stdout)).toHaveLength(3);
    expect((await cli(["https://s.test/", "--sitemap", "--fail-under", "A"], s.impl)).code).toBe(1);
  });

  test("--baseline, --fail-on-regression and --sarif", async () => {
    const baseline = join(dir, "baseline.json");
    expect((await cli(["https://s.test/", "--format", "json", "--output", baseline], site(GOOD).impl)).code).toBe(0);

    const same = await cli(["https://s.test/", "--baseline", baseline, "--fail-on-regression"], site(GOOD).impl);
    expect(same.code).toBe(0);
    expect(same.stdout).toMatch(/Changes since baseline\n\s+No changes\./);

    const sarifPath = join(dir, "out.sarif");
    const worse = await cli(["https://s.test/", "--baseline", baseline, "--fail-on-regression", "--sarif", sarifPath], site(NO_HSTS).impl);
    expect(worse.code).toBe(1);
    expect(worse.stdout).toMatch(/▼ Strict-Transport-Security {2}pass → fail/);
    expect(JSON.parse(readFileSync(sarifPath, "utf8")).runs[0].results.some((x: { ruleId: string }) => x.ruleId === "hsts")).toBe(true);

    const md = await cli(["https://s.test/", "--baseline", baseline, "--format", "markdown"], site(NO_HSTS).impl);
    expect(md.stdout).toContain("| 🔻 | Strict-Transport-Security | pass | fail |");
  });

  test("option errors", async () => {
    expect((await cli(["https://s.test/", "--fail-on-regression"], site(GOOD).impl)).stderr).toMatch(/needs --baseline/);
    expect((await cli(["https://s.test/", "--baseline", join(dir, "missing.json")], site(GOOD).impl)).stderr).toMatch(/Baseline not found/);
    writeFileSync(join(dir, "bad.json"), '{"nope":true}');
    expect((await cli(["https://s.test/", "--baseline", join(dir, "bad.json")], site(GOOD).impl)).code).toBe(2);
    expect((await cli(["https://s.test/", "--max-pages", "0"], site(GOOD).impl)).code).toBe(2);
    expect((await cli(["https://s.test/", "--format", "sarif"], site(GOOD).impl)).stdout).toMatch(/"version": "2.1.0"/);
  });
});
