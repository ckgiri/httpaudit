import { promises as dns } from "node:dns";
import { siteOf } from "./checks.js";
import type { DnsInfo } from "./types.js";

type Result<T> = { ok: true; value: T } | { ok: false; none: boolean };

/** ENODATA / ENOTFOUND are definite "no such record" answers; anything else (timeouts, SERVFAIL) means we don't know. */
async function settle<T>(p: Promise<T>): Promise<Result<T>> {
  try {
    return { ok: true, value: await p };
  } catch (error) {
    const code = (error as { code?: string }).code ?? "";
    return { ok: false, none: code === "ENODATA" || code === "ENOTFOUND" || code === "ENONAME" };
  }
}

/** The TXT record at `name` that starts with `prefix`: the record, "" when there's none, undefined when unknown. */
async function txt(resolver: dns.Resolver, name: string, prefix: RegExp): Promise<string | undefined> {
  const r = await settle(resolver.resolveTxt(name));
  if (!r.ok) return r.none ? "" : undefined;
  return r.value.map((chunks) => chunks.join("")).find((t) => prefix.test(t)) ?? "";
}

type Caa = { critical: number; issue?: string; issuewild?: string; iodef?: string; contactemail?: string; contactphone?: string };
const CAA_TAGS = ["issue", "issuewild", "issuemail", "iodef", "contactemail", "contactphone"];

/** CAA applies from the nearest name up the tree that has records (RFC 8659). */
async function caa(resolver: dns.Resolver, host: string, domain: string): Promise<string[] | undefined> {
  const labels = host.split(".");
  for (let i = 0; i < labels.length - 1; i++) {
    const name = labels.slice(i).join(".");
    const r = await settle(resolver.resolveCaa(name) as Promise<Caa[]>);
    if (!r.ok && !r.none) return undefined;
    if (r.ok && r.value.length) {
      return r.value.map((x) => {
        const [tag, value] = Object.entries(x).find(([k]) => CAA_TAGS.includes(k)) ?? ["unknown", ""];
        return `${x.critical ?? 0} ${tag} "${value}"`;
      });
    }
    if (name === domain) break;
  }
  return [];
}

/** DNSSEC validation status from a validating DNS-over-HTTPS resolver (the AD flag). */
async function dnssec(domain: string, f: typeof fetch, timeoutMs: number): Promise<boolean | undefined> {
  try {
    const res = await f(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=SOA`, {
      headers: { accept: "application/dns-json" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return undefined;
    const data = (await res.json()) as { Status?: number; AD?: boolean };
    return data.Status === 0 ? data.AD === true : undefined;
  } catch {
    return undefined;
  }
}

/** DNS and email security records for a host and its registrable domain. Never throws; unknown fields stay undefined. */
export async function lookupDns(host: string, f: typeof fetch = fetch, timeoutMs = 10_000): Promise<DnsInfo> {
  const domain = siteOf(host);
  const resolver = new dns.Resolver({ timeout: Math.min(timeoutMs, 5000), tries: 2 });
  const [caaRecords, signed, aaaa, mx, spf, dmarc, mtaSts] = await Promise.all([
    caa(resolver, host, domain),
    dnssec(domain, f, Math.min(timeoutMs, 8000)),
    settle(resolver.resolve6(host)),
    settle(resolver.resolveMx(domain)),
    txt(resolver, domain, /^v=spf1(\s|$)/i),
    txt(resolver, `_dmarc.${domain}`, /^v=DMARC1/i),
    txt(resolver, `_mta-sts.${domain}`, /^v=STSv1/i),
  ]);
  return {
    domain,
    caa: caaRecords,
    dnssec: signed,
    ipv6: aaaa.ok ? aaaa.value.length > 0 : aaaa.none ? false : undefined,
    mx: mx.ok ? mx.value.some((r) => r.exchange && r.exchange !== ".") : mx.none ? false : undefined,
    spf,
    dmarc,
    mtaSts,
  };
}
