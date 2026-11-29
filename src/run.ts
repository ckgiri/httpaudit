import { readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { audit, normalizeUrl, type AuditOptions } from "./audit.js";
import { compare, parseBaseline, type Comparison } from "./baseline.js";
import { GRADE_ORDER } from "./checks.js";
import { STACKS, type Stack } from "./fixes.js";
import { formatResults, type OutputFormat } from "./format.js";
import { toSarif } from "./sarif.js";
import { discoverPages } from "./sitemap.js";
import type { AuditResult } from "./types.js";

declare const __VERSION__: string;
const VERSION = typeof __VERSION__ !== "undefined" ? __VERSION__ : "dev";

const HELP = `httpaudit - all-in-one website security check

Usage
  httpaudit <url> [more urls...] [options]

Checks HTTPS and redirects, security headers (HSTS, CSP, X-Frame-Options…),
cookies, CORS, mixed content, TLS certificate and security.txt, then grades A+ to F.

Options
  --fix <stack>          Paste-ready config: nextjs, vercel, netlify, nginx, apache, express
  --fail-under <min>     Exit 1 below a grade (B) or score (70), for CI
  --sitemap              Also check every page listed in the site's sitemap
  --max-pages <n>        Pages to check with --sitemap (default: 50)
  --baseline <file>      Compare with an earlier --format json report
  --fail-on-regression   Exit 1 if anything got worse than the baseline
  --format <type>        terminal | markdown | json | sarif (default: terminal)
  --output <file>        Write the report to a file
  --sarif <file>         Also write SARIF (for GitHub code scanning) alongside the report
  --timeout <ms>         Per-request timeout (default: 15000)
  -h, --help             Show help
  -v, --version          Show version

Examples
  npx httpaudit example.com
  npx httpaudit https://example.com --fix nextjs
  npx httpaudit example.com --sitemap --fail-under B
  npx httpaudit example.com --format json --output baseline.json
  npx httpaudit example.com --baseline baseline.json --fail-on-regression

Exit codes
  0  ok   1  below --fail-under, or a regression with --fail-on-regression   2  error`;

export interface CliIO {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  color: boolean;
  audit?: AuditOptions;
}

const defaultIO: CliIO = {
  stdout: (t) => console.log(t),
  stderr: (t) => console.error(t),
  color: (process.stdout.isTTY === true || Boolean(process.env.FORCE_COLOR)) && !process.env.NO_COLOR,
};

/** True when the result is below the threshold (a grade like "B" or a score like 70). */
export function belowThreshold(result: AuditResult, threshold: string): boolean {
  const asNumber = Number(threshold);
  if (Number.isFinite(asNumber)) return result.score < asNumber;
  return GRADE_ORDER.indexOf(result.grade) < GRADE_ORDER.indexOf(threshold.toUpperCase());
}

/** Run tasks with at most `limit` in flight, keeping order. */
async function pool<T, R>(items: T[], limit: number, run: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (next < items.length) {
        const i = next++;
        out[i] = await run(items[i]!);
      }
    }),
  );
  return out;
}

export async function runCli(argv: string[], io: CliIO = defaultIO): Promise<number> {
  try {
    const { values, positionals } = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        fix: { type: "string" },
        "fail-under": { type: "string" },
        sitemap: { type: "boolean" },
        "max-pages": { type: "string" },
        baseline: { type: "string" },
        "fail-on-regression": { type: "boolean" },
        format: { type: "string" },
        output: { type: "string" },
        sarif: { type: "string" },
        timeout: { type: "string" },
        help: { type: "boolean", short: "h" },
        version: { type: "boolean", short: "v" },
      },
    });
    if (values.help || (!positionals.length && !values.version)) {
      io.stdout(HELP);
      return 0;
    }
    if (values.version) {
      io.stdout(VERSION);
      return 0;
    }

    const format = (values.format ?? "terminal") as OutputFormat;
    if (!["terminal", "markdown", "json", "sarif"].includes(format)) throw new Error("--format must be terminal, markdown, json or sarif");
    const stack = values.fix?.toLowerCase() as Stack | undefined;
    if (stack && !STACKS.includes(stack)) throw new Error(`--fix must be one of: ${STACKS.join(", ")}`);
    const threshold = values["fail-under"];
    if (threshold !== undefined && !Number.isFinite(Number(threshold)) && !GRADE_ORDER.includes(threshold.toUpperCase())) {
      throw new Error(`--fail-under takes a grade (A+ … F) or a score (0-100), got "${threshold}"`);
    }
    const timeoutMs = values.timeout === undefined ? undefined : Number(values.timeout);
    if (timeoutMs !== undefined && !(Number.isFinite(timeoutMs) && timeoutMs > 0)) throw new Error("--timeout must be a positive number of milliseconds");
    const maxPages = values["max-pages"] === undefined ? 50 : Number(values["max-pages"]);
    if (!(Number.isInteger(maxPages) && maxPages > 0)) throw new Error("--max-pages must be a positive whole number");
    if (values["fail-on-regression"] && !values.baseline) throw new Error("--fail-on-regression needs --baseline <file>");

    let baseline: AuditResult[] | undefined;
    if (values.baseline) {
      let text: string;
      try {
        text = readFileSync(values.baseline, "utf8");
      } catch {
        throw new Error(`Baseline not found: ${values.baseline}`);
      }
      baseline = parseBaseline(text);
    }

    const options: AuditOptions = { ...io.audit, timeoutMs: timeoutMs ?? io.audit?.timeoutMs };
    const results: AuditResult[] = [];
    for (const input of positionals) {
      const home = await audit(input, options);
      results.push(home);
      if (values.sitemap && !home.error) {
        const { pages } = await discoverPages(home.finalUrl, { fetch: options.fetch, maxPages, timeoutMs: options.timeoutMs });
        const strip = (u: string) => u.replace(/\/+$/, "");
        const rest = pages.filter((p) => strip(p) !== strip(home.finalUrl) && strip(p) !== strip(normalizeUrl(input))).slice(0, maxPages - 1);
        if (!pages.length) io.stderr(`httpaudit: no sitemap found for ${home.finalUrl}; checked the homepage only`);
        results.push(...(await pool(rest, 4, (p) => audit(p, { ...options, pageOnly: true }))));
      }
    }

    const comparison: Comparison | undefined = baseline ? compare(results, baseline) : undefined;
    const text = formatResults(results, format, { stack, color: format === "terminal" && io.color && !values.output, comparison, pages: Boolean(values.sitemap) });
    if (values.output) writeFileSync(values.output, `${text}\n`);
    else io.stdout(text);
    if (values.sarif) writeFileSync(values.sarif, `${toSarif(results)}\n`);

    if (results.some((r) => r.error)) return 2;
    if (threshold !== undefined && results.some((r) => belowThreshold(r, threshold))) return 1;
    if (values["fail-on-regression"] && comparison?.regressions.length) return 1;
    return 0;
  } catch (error) {
    io.stderr(`httpaudit: ${error instanceof Error ? error.message : String(error)}`);
    return 2;
  }
}
