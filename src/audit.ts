import { analyze, recommend, score, siteOf } from "./checks.js";
import type { AuditResult, Hop, TlsInfo } from "./types.js";

export interface AuditOptions {
  fetch?: typeof fetch;
  /** Inspect the TLS certificate (replaceable for tests). */
  tls?: (host: string, port: number) => Promise<TlsInfo>;
  /** Per-request timeout. Default 15000 ms. */
  timeoutMs?: number;
  now?: number;
  /**
   * Only check what can differ per page (headers, cookies, CORS, content).
   * Skips site-wide checks: the http:// redirect, TLS, security.txt and the HSTS preload list.
   */
  pageOnly?: boolean;
}

/** Whether the host (or its registrable domain) is on the HSTS preload list. Undefined when the list can't be reached. */
async function hstsPreloaded(host: string, f: typeof fetch, timeoutMs: number): Promise<boolean | undefined> {
  for (const domain of [...new Set([host, siteOf(host)])]) {
    const res = await f(`https://hstspreload.org/api/v2/status?domain=${encodeURIComponent(domain)}`, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) return undefined;
    const data = (await res.json()) as { status?: string };
    if (data.status === "preloaded") return true;
  }
  return false;
}

const UA = "httpaudit (+https://github.com/ckgiri/httpaudit)";
const MAX_HOPS = 10;
const MAX_HTML = 2 * 1024 * 1024;
const PROBE_ORIGIN = "https://httpaudit-cors-probe.example";

export function normalizeUrl(input: string): string {
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(input) ? input : `https://${input}`;
  const url = new URL(withScheme);
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error(`Only http:// and https:// URLs can be audited: ${input}`);
  return url.toString();
}

function headerRecord(res: Response): Record<string, string> {
  const out: Record<string, string> = {};
  res.headers.forEach((value, key) => {
    if (key !== "set-cookie") out[key.toLowerCase()] = value;
  });
  return out;
}

function setCookies(res: Response): string[] {
  const h = res.headers as Headers & { getSetCookie?: () => string[] };
  if (typeof h.getSetCookie === "function") return h.getSetCookie();
  const raw = res.headers.get("set-cookie");
  return raw ? raw.split(/,(?=\s*[^;,=\s]+=)/) : [];
}

interface Followed {
  hops: Hop[];
  final: Response;
  cookies: string[];
}

async function follow(start: string, f: typeof fetch, timeoutMs: number): Promise<Followed> {
  const hops: Hop[] = [];
  const cookies: string[] = [];
  const seen = new Set<string>();
  let url = start;
  for (let i = 0; i <= MAX_HOPS; i++) {
    if (seen.has(url)) throw new Error(`redirect loop at ${url}`);
    seen.add(url);
    const res = await f(url, { redirect: "manual", headers: { "user-agent": UA, accept: "text/html,*/*" }, signal: AbortSignal.timeout(timeoutMs) });
    cookies.push(...setCookies(res));
    const location = res.headers.get("location") ?? undefined;
    hops.push(location && res.status >= 300 && res.status < 400 ? { url, status: res.status, location } : { url, status: res.status });
    if (res.status >= 300 && res.status < 400 && location) {
      res.body?.cancel().catch(() => {});
      url = new URL(location, url).toString();
      continue;
    }
    return { hops, final: res, cookies };
  }
  throw new Error(`more than ${MAX_HOPS} redirects`);
}

async function readLimited(res: Response): Promise<string> {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (size < MAX_HTML) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      size += value.byteLength;
    }
  } finally {
    reader.cancel().catch(() => {});
  }
  return new TextDecoder().decode(Buffer.concat(chunks).subarray(0, MAX_HTML));
}

/** Certificate details from a direct TLS connection. Never throws. */
export async function inspectTls(host: string, port: number, timeoutMs = 10_000, now = Date.now()): Promise<TlsInfo> {
  const tls = await import("node:tls");
  return new Promise((done) => {
    const socket = tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout: timeoutMs }, () => {
      const cert = socket.getPeerCertificate();
      const validTo = cert?.valid_to ? new Date(cert.valid_to) : undefined;
      done({
        connected: true,
        authorized: socket.authorized,
        authorizationError: socket.authorizationError ? String(socket.authorizationError) : undefined,
        protocol: socket.getProtocol() ?? undefined,
        issuer: (cert?.issuer?.O as string | undefined) ?? (cert?.issuer?.CN as string | undefined),
        validTo: validTo ? validTo.toISOString().slice(0, 10) : undefined,
        daysLeft: validTo ? Math.floor((validTo.getTime() - now) / 86_400_000) : undefined,
      });
      socket.end();
    });
    socket.on("timeout", () => {
      socket.destroy();
      done({ connected: false, authorized: false, error: "timed out" });
    });
    socket.on("error", (error) => done({ connected: false, authorized: false, error: error.message }));
  });
}

/** Audit one URL: redirects, headers, cookies, CORS, page content, TLS and security.txt. */
export async function audit(input: string, options: AuditOptions = {}): Promise<AuditResult> {
  const f = options.fetch ?? fetch;
  const timeoutMs = options.timeoutMs ?? 15_000;
  const url = normalizeUrl(input);

  let main: Followed;
  try {
    main = await follow(url, f, timeoutMs);
  } catch (error) {
    const message = (error as Error).name === "TimeoutError" ? "timed out" : (error as Error).message;
    return { url, finalUrl: url, status: 0, redirects: [], headers: {}, cookies: [], checks: [], score: 0, grade: "F", recommendations: [], notes: [], error: `Couldn't load ${url}: ${message}` };
  }
  const finalUrl = main.hops[main.hops.length - 1]!.url;
  const final = new URL(finalUrl);

  const site = !options.pageOnly;
  const sendsHsts = Boolean(main.final.headers.get("strict-transport-security"));
  const tasks = await Promise.allSettled([
    // The http:// version, to check the HTTPS upgrade.
    site && url.startsWith("https:") ? follow(url.replace(/^https:/, "http:"), f, timeoutMs) : Promise.resolve(undefined),
    // CORS: does the site echo back an arbitrary Origin?
    f(finalUrl, { redirect: "manual", headers: { "user-agent": UA, origin: PROBE_ORIGIN }, signal: AbortSignal.timeout(timeoutMs) }),
    site ? f(`${final.origin}/.well-known/security.txt`, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(timeoutMs) }) : Promise.reject(new Error("skipped")),
    site && final.protocol === "https:" ? (options.tls ?? ((h, p) => inspectTls(h, p, timeoutMs, options.now)))(final.hostname, Number(final.port || 443)) : Promise.resolve(undefined),
    site && final.protocol === "https:" && sendsHsts ? hstsPreloaded(final.hostname, f, timeoutMs) : Promise.resolve(undefined),
  ]);

  const [httpTask, corsTask, txtTask, tlsTask, preloadTask] = tasks;
  let cors: { reflected: boolean; credentials: boolean } | undefined;
  if (corsTask.status === "fulfilled") {
    const r = corsTask.value;
    cors = { reflected: r.headers.get("access-control-allow-origin") === PROBE_ORIGIN, credentials: r.headers.get("access-control-allow-credentials")?.toLowerCase() === "true" };
    r.body?.cancel().catch(() => {});
  }
  let securityTxt: { found: boolean; expires?: string } | undefined;
  if (txtTask.status === "fulfilled") {
    const r = txtTask.value;
    const text = r.ok && /text\/plain/i.test(r.headers.get("content-type") ?? "") ? await r.text().catch(() => "") : (r.body?.cancel().catch(() => {}), "");
    const found = /^\s*contact\s*:/im.test(text);
    securityTxt = { found, expires: found ? /^\s*expires\s*:\s*(\S+)/im.exec(text)?.[1] : undefined };
  }

  const headers = headerRecord(main.final);
  const isHtml = /text\/html|application\/xhtml/i.test(headers["content-type"] ?? "");
  const html = isHtml && main.final.status < 400 ? await readLimited(main.final) : (main.final.body?.cancel().catch(() => {}), undefined);

  const checks = analyze({
    url,
    finalUrl,
    headers,
    setCookies: main.cookies,
    redirects: main.hops,
    httpRedirects: httpTask.status === "fulfilled" ? httpTask.value?.hops : undefined,
    httpError: httpTask.status === "rejected" ? String((httpTask.reason as Error)?.message ?? httpTask.reason) : undefined,
    html,
    cors,
    securityTxt,
    tls: tlsTask.status === "fulfilled" ? tlsTask.value : undefined,
    hstsPreloaded: preloadTask.status === "fulfilled" ? preloadTask.value === true : false,
    now: options.now,
  });
  const { score: value, grade } = score(checks);
  const { recommendations, notes } = recommend(checks, headers);
  return {
    url,
    finalUrl,
    status: main.final.status,
    redirects: main.hops,
    httpRedirects: httpTask.status === "fulfilled" ? httpTask.value?.hops : undefined,
    tls: tlsTask.status === "fulfilled" ? tlsTask.value : undefined,
    headers,
    cookies: main.cookies,
    checks,
    score: value,
    grade,
    recommendations,
    notes,
  };
}
