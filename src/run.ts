import { writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { audit, type AuditOptions } from "./audit.js";
import { GRADE_ORDER } from "./checks.js";
import { STACKS, type Stack } from "./fixes.js";
import { formatResults, type OutputFormat } from "./format.js";
import type { AuditResult } from "./types.js";

declare const __VERSION__: string;
const VERSION = typeof __VERSION__ !== "undefined" ? __VERSION__ : "dev";

const HELP = `httpaudit - all-in-one website security check

Usage
  httpaudit <url> [more urls...] [options]

Checks HTTPS and redirects, security headers (HSTS, CSP, X-Frame-Options…),
cookies, CORS, mixed content, TLS certificate and security.txt, then grades A+ to F.

Options
  --fix <stack>        Paste-ready config: nextjs, vercel, netlify, nginx, apache, express
  --fail-under <min>   Exit 1 below a grade (B) or score (70), for CI
  --format <type>      terminal | markdown | json (default: terminal)
  --output <file>      Write the report to a file
  --timeout <ms>       Per-request timeout (default: 15000)
  -h, --help           Show help
  -v, --version        Show version

Examples
  npx httpaudit example.com
  npx httpaudit https://example.com --fix nextjs
  npx httpaudit example.com --fail-under B --format markdown

Exit codes
  0  ok   1  below --fail-under   2  error (site unreachable, bad options)`;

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

export async function runCli(argv: string[], io: CliIO = defaultIO): Promise<number> {
  try {
    const { values, positionals } = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        fix: { type: "string" },
        "fail-under": { type: "string" },
        format: { type: "string" },
        output: { type: "string" },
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
    if (!["terminal", "markdown", "json"].includes(format)) throw new Error("--format must be terminal, markdown or json");
    const stack = values.fix?.toLowerCase() as Stack | undefined;
    if (stack && !STACKS.includes(stack)) throw new Error(`--fix must be one of: ${STACKS.join(", ")}`);
    const threshold = values["fail-under"];
    if (threshold !== undefined && !Number.isFinite(Number(threshold)) && !GRADE_ORDER.includes(threshold.toUpperCase())) {
      throw new Error(`--fail-under takes a grade (A+ … F) or a score (0-100), got "${threshold}"`);
    }
    const timeoutMs = values.timeout === undefined ? undefined : Number(values.timeout);
    if (timeoutMs !== undefined && !(Number.isFinite(timeoutMs) && timeoutMs > 0)) throw new Error("--timeout must be a positive number of milliseconds");

    const results: AuditResult[] = [];
    for (const url of positionals) results.push(await audit(url, { ...io.audit, timeoutMs: timeoutMs ?? io.audit?.timeoutMs }));

    const text = formatResults(results, format, { stack, color: format === "terminal" && io.color && !values.output });
    if (values.output) writeFileSync(values.output, `${text}\n`);
    else io.stdout(text);

    if (results.some((r) => r.error)) return 2;
    if (threshold !== undefined && results.some((r) => belowThreshold(r, threshold))) return 1;
    return 0;
  } catch (error) {
    io.stderr(`httpaudit: ${error instanceof Error ? error.message : String(error)}`);
    return 2;
  }
}
