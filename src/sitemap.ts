const UA = "httpaudit (+https://github.com/httpaudit/httpaudit)";
const MAX_SITEMAPS = 20;

const decode = (s: string) => s.replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'");
const locs = (xml: string) => [...xml.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)].map((m) => decode(m[1]!));

async function getText(url: string, f: typeof fetch, timeoutMs: number): Promise<string | undefined> {
  try {
    const res = await f(url, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(timeoutMs) });
    return res.ok ? await res.text() : (res.body?.cancel().catch(() => {}), undefined);
  } catch {
    return undefined;
  }
}

export interface SitemapOptions {
  fetch?: typeof fetch;
  /** Stop after this many pages. Default 50. */
  maxPages?: number;
  timeoutMs?: number;
}

/**
 * Page URLs from a site's sitemap. `site` can be a page (its origin's sitemap is used) or a sitemap URL.
 * Looks at Sitemap: lines in robots.txt, then /sitemap.xml, and follows sitemap indexes. Only same-origin pages are kept.
 */
export async function discoverPages(site: string, options: SitemapOptions = {}): Promise<{ sitemap?: string; pages: string[] }> {
  const f = options.fetch ?? fetch;
  const timeoutMs = options.timeoutMs ?? 15_000;
  const max = options.maxPages ?? 50;
  const origin = new URL(site).origin;

  let starts: string[];
  if (/\.xml(\.gz)?($|\?)/i.test(new URL(site).pathname)) starts = [site];
  else {
    const robots = await getText(`${origin}/robots.txt`, f, timeoutMs);
    const declared = robots ? [...robots.matchAll(/^\s*sitemap\s*:\s*(\S+)/gim)].map((m) => m[1]!) : [];
    starts = declared.length ? declared : [`${origin}/sitemap.xml`];
  }

  const pages: string[] = [];
  const queue = [...starts];
  const seen = new Set<string>();
  let found: string | undefined;
  while (queue.length && seen.size < MAX_SITEMAPS && pages.length < max) {
    const url = queue.shift()!;
    if (seen.has(url)) continue;
    seen.add(url);
    const xml = await getText(url, f, timeoutMs);
    if (!xml) continue;
    found ??= url;
    if (/<sitemapindex\b/i.test(xml)) queue.push(...locs(xml));
    else {
      for (const loc of locs(xml)) {
        try {
          if (new URL(loc).origin === origin && !pages.includes(loc)) pages.push(loc);
        } catch {
          // skip malformed entries
        }
        if (pages.length >= max) break;
      }
    }
  }
  return { sitemap: found, pages };
}
