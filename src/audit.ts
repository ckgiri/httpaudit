import { analyze, recommend, score, siteOf } from "./checks.js";
import { lookupDns } from "./dns.js";
import type { AuditResult, DnsInfo, Hop, TlsInfo } from "./types.js";

export interface AuditOptions {
  fetch?: typeof fetch;
  /** Inspect the TLS certificate (replaceable for tests). */
  tls?: (host: string, port: number) => Promise<TlsInfo>;
  /** Look up DNS and email records (replaceable for tests; pass false to skip). */
  dns?: ((host: string) => Promise<DnsInfo>) | false;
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

const UA = "httpaudit (+https://github.com/httpaudit/httpaudit)";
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

export interface TlsOptions {
  timeoutMs?: number;
  now?: number;
  /** Custom DNS lookup for the connection (e.g. one that refuses private addresses). */
  lookup?: import("node:net").LookupFunction;
  /** Also try TLS 1.0/1.1 to see whether the server still accepts them. Default true. */
  probeLegacy?: boolean;
}

type TlsModule = typeof import("node:tls");

const LEGACY: import("node:tls").ConnectionOptions = { minVersion: "TLSv1", maxVersion: "TLSv1.1", ciphers: "DEFAULT@SECLEVEL=0" };

function handshake(tls: TlsModule, host: string, port: number, o: TlsOptions, extra: import("node:tls").ConnectionOptions = {}): Promise<import("node:tls").TLSSocket> {
  return new Promise((resolve, reject) => {
    // SNI takes a hostname, never an IP address.
    const socket = tls.connect({ host, port, servername: /^[\d.]+$|:/.test(host) ? undefined : host, rejectUnauthorized: false, timeout: o.timeoutMs ?? 10_000, lookup: o.lookup, ...extra }, () => resolve(socket));
    socket.on("timeout", () => {
      socket.destroy();
      reject(new Error("timed out"));
    });
    socket.on("error", reject);
  });
}

/** Whether the server completes a handshake capped at TLS 1.1 (OpenSSL needs security level 0 to offer it at all). */
async function legacyVersions(tls: TlsModule, host: string, port: number, o: TlsOptions): Promise<string[] | undefined> {
  try {
    const socket = await handshake(tls, host, port, o, LEGACY);
    const protocol = socket.getProtocol();
    socket.end();
    return protocol ? [protocol] : [];
  } catch (error) {
    // A refused handshake means legacy versions are off; a network failure means we don't know.
    return /timed out|ECONNRESET|ENOTFOUND|EAI_AGAIN|ECONNREFUSED|private|reserved/i.test((error as Error).message) ? undefined : [];
  }
}

/** Certificate and protocol details from direct TLS connections. Never throws. */
export async function inspectTls(host: string, port: number, timeoutMsOrOptions: number | TlsOptions = 10_000, now = Date.now()): Promise<TlsInfo> {
  const o: TlsOptions = typeof timeoutMsOrOptions === "number" ? { timeoutMs: timeoutMsOrOptions, now } : timeoutMsOrOptions;
  const at = o.now ?? now;
  const tls = await import("node:tls");
  const legacy = o.probeLegacy === false ? Promise.resolve(undefined) : legacyVersions(tls, host, port, o);
  const describe = (socket: import("node:tls").TLSSocket): TlsInfo => {
    const cert = socket.getPeerCertificate() as import("node:tls").PeerCertificate & { asn1Curve?: string; nistCurve?: string; bits?: number };
    const validTo = cert?.valid_to ? new Date(cert.valid_to) : undefined;
    const ec = Boolean(cert?.asn1Curve || cert?.nistCurve);
    const curveBits = Number(/(\d{3})/.exec(cert?.nistCurve ?? cert?.asn1Curve ?? "")?.[1] ?? NaN);
    return {
      connected: true,
      authorized: socket.authorized,
      authorizationError: socket.authorizationError ? String((socket.authorizationError as Error & { code?: string }).code ?? socket.authorizationError) : undefined,
      protocol: socket.getProtocol() ?? undefined,
      issuer: (cert?.issuer?.O as string | undefined) ?? (cert?.issuer?.CN as string | undefined),
      validTo: validTo ? validTo.toISOString().slice(0, 10) : undefined,
      daysLeft: validTo ? Math.floor((validTo.getTime() - at) / 86_400_000) : undefined,
      keyType: ec ? "EC" : cert?.modulus ? "RSA" : undefined,
      keyBits: cert?.bits ?? (Number.isFinite(curveBits) ? curveBits : undefined),
    };
  };
  try {
    const socket = await handshake(tls, host, port, o);
    const info = describe(socket);
    socket.end();
    info.legacyProtocols = await legacy;
    return info;
  } catch (error) {
    const versions = await legacy.catch(() => undefined);
    // A server that only speaks TLS 1.0/1.1 refuses modern clients; describe it over the old protocol instead.
    if (versions?.length) {
      try {
        const socket = await handshake(tls, host, port, o, LEGACY);
        const info = describe(socket);
        socket.end();
        return { ...info, legacyProtocols: versions };
      } catch {
        // fall through
      }
    }
    return { connected: false, authorized: false, error: (error as Error).message };
  }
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
  const tasks = await Promise.allSettled([
    // The http:// version, to check the HTTPS upgrade.
    site && url.startsWith("https:") ? follow(url.replace(/^https:/, "http:"), f, timeoutMs) : Promise.resolve(undefined),
    // CORS: does the site echo back an arbitrary Origin?
    f(finalUrl, { redirect: "manual", headers: { "user-agent": UA, origin: PROBE_ORIGIN }, signal: AbortSignal.timeout(timeoutMs) }),
    site ? f(`${final.origin}/.well-known/security.txt`, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(timeoutMs) }) : Promise.reject(new Error("skipped")),
    site && final.protocol === "https:" ? (options.tls ?? ((h, p) => inspectTls(h, p, { timeoutMs, now: options.now })))(final.hostname, Number(final.port || 443)) : Promise.resolve(undefined),
    // Preloaded domains are HTTPS-only in browsers even without the header, as the Observatory accounts for.
    site && final.protocol === "https:" ? hstsPreloaded(final.hostname, f, timeoutMs) : Promise.resolve(undefined),
    site && options.dns !== false ? (options.dns ?? ((h: string) => lookupDns(h, f, timeoutMs)))(final.hostname) : Promise.resolve(undefined),
  ] as const);

  const [httpTask, corsTask, txtTask, tlsTask, preloadTask, dnsTask] = tasks;
  let secondResponseCsp: string | undefined;
  let cors: { reflected: boolean; credentials: boolean } | undefined;
  if (corsTask.status === "fulfilled") {
    const r = corsTask.value;
    cors = { reflected: r.headers.get("access-control-allow-origin") === PROBE_ORIGIN, credentials: r.headers.get("access-control-allow-credentials")?.toLowerCase() === "true" };
    // The probe is a second request for the same page: a CSP nonce that comes back unchanged isn't a nonce.
    secondResponseCsp = r.headers.get("content-security-policy") ?? undefined;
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
    dns: dnsTask.status === "fulfilled" ? dnsTask.value : undefined,
    secondResponseCsp,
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
    dns: dnsTask.status === "fulfilled" ? dnsTask.value : undefined,
    headers,
    cookies: main.cookies,
    checks,
    score: value,
    grade,
    recommendations,
    notes,
  };
}
