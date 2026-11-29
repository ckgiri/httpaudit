import type { Comparison } from "./baseline.js";
import { renderFix, stackLabel, type Stack } from "./fixes.js";
import { toSarif } from "./sarif.js";
import type { AuditResult, Check, Hop } from "./types.js";

export type OutputFormat = "terminal" | "markdown" | "json" | "sarif";

export interface FormatOptions {
  stack?: Stack;
  color?: boolean;
  /** Changes since a baseline report. */
  comparison?: Comparison;
  /** The results are pages of one site (--sitemap): show the first in full and the rest as a table. */
  pages?: boolean;
}

const pathOf = (url: string) => {
  try {
    const u = new URL(url);
    return u.pathname + u.search;
  } catch {
    return url;
  }
};
const failing = (r: AuditResult) => r.checks.filter((c) => c.status === "fail").map((c) => c.title);

/** Problems shared by many pages, e.g. "Content-Security-Policy fails on 12 of 40 pages". */
function commonProblems(results: AuditResult[]): string[] {
  const ok = results.filter((r) => !r.error);
  const counts = new Map<string, number>();
  for (const r of ok) for (const t of new Set(failing(r))) counts.set(t, (counts.get(t) ?? 0) + 1);
  return [...counts].sort((a, b) => b[1] - a[1]).map(([t, n]) => `${t} fails on ${n} of ${ok.length} page${ok.length === 1 ? "" : "s"}`);
}

const ICON: Record<Check["status"], string> = { pass: "✓", warn: "⚠", fail: "✗", info: "•" };
const SECTION: Array<[Check["category"][], string]> = [
  [["transport"], "HTTPS & redirects"],
  [["headers", "csp"], "Security headers"],
  [["cookies"], "Cookies"],
  [["cors"], "CORS"],
  [["content"], "Page content"],
  [["tls"], "TLS"],
  [["disclosure"], "Disclosure"],
  [["dns"], "DNS & email (not graded)"],
];

function chain(hops: Hop[]): string {
  return hops.map((h, i) => (i === 0 ? `${h.url} ${h.status}` : `→ ${h.url} ${h.status}`)).join(" ");
}

function counts(r: AuditResult): string {
  const n = (s: Check["status"]) => r.checks.filter((c) => c.status === s).length;
  const warnings = n("warn");
  return `${n("pass")} passed · ${n("fail")} failed · ${warnings} warning${warnings === 1 ? "" : "s"}`;
}

function terminal(r: AuditResult, stack: Stack | undefined, color: boolean): string {
  const paint = (code: number) => (t: string) => (color ? `\x1b[${code}m${t}\x1b[0m` : t);
  const bold = paint(1);
  const dim = paint(2);
  const red = paint(31);
  const yellow = paint(33);
  const green = paint(32);
  const statusColor = { pass: green, warn: yellow, fail: red, info: dim };
  const gradeColor = r.grade.startsWith("A") ? green : r.grade.startsWith("B") || r.grade.startsWith("C") ? yellow : red;

  if (r.error) return `${bold("httpaudit")} ${dim("·")} ${r.url}\n\n${red("✗")} ${r.error}`;
  const out: string[] = [];
  out.push(`${bold("httpaudit")} ${dim("·")} ${r.finalUrl} ${dim("·")} Grade ${gradeColor(bold(r.grade))} ${dim(`· score ${r.score}`)}`);
  out.push(dim(counts(r)));
  if (r.redirects.length > 1) out.push("", dim(`Redirects: ${chain(r.redirects)}`));
  if (r.httpRedirects && r.httpRedirects.length) out.push(dim(`From http: ${chain(r.httpRedirects)}`));

  for (const [cats, title] of SECTION) {
    const items = r.checks.filter((c) => cats.includes(c.category));
    if (!items.length) continue;
    out.push("", bold(title));
    for (const c of items) {
      const points = c.score ? dim(` ${c.score > 0 ? "+" : ""}${c.score}`) : "";
      out.push(`  ${statusColor[c.status](ICON[c.status])} ${c.title}${points}`);
      if (c.status !== "pass" || c.category === "tls") out.push(`    ${dim(c.message)}`);
    }
  }

  if (r.recommendations.length || r.notes.length) {
    out.push("", bold(stack ? `Fix for ${stackLabel(stack)}` : "How to fix"));
    if (stack && r.recommendations.length) out.push(...renderFix(stack, r.recommendations).split("\n").map((l) => `  ${l}`));
    else for (const rec of r.recommendations) out.push(`  ${rec.name}: ${rec.value.length > 80 ? `${rec.value.slice(0, 77)}…` : rec.value}`);
    for (const rec of r.recommendations.filter((x) => x.note)) out.push(dim(`  • ${rec.name}: ${rec.note}`));
    for (const note of r.notes) out.push(`  ${dim("•")} ${note}`);
    if (!stack && r.recommendations.length) out.push(dim("  Add --fix nextjs|vercel|netlify|nginx|apache|express for paste-ready config."));
  }
  return out.join("\n");
}

const md = (t: string) => t.replace(/\|/g, "\\|");

function markdown(r: AuditResult, stack: Stack | undefined): string {
  if (r.error) return `## httpaudit: ${r.url}\n\n❌ ${r.error}`;
  const emoji: Record<Check["status"], string> = { pass: "✅", warn: "⚠️", fail: "❌", info: "ℹ️" };
  const out = [`## httpaudit: ${r.finalUrl}`, "", `**Grade ${r.grade}** · score ${r.score} · ${counts(r)}`, "", "| | Check | Details |", "|---|---|---|"];
  for (const c of r.checks) out.push(`| ${emoji[c.status]} | ${md(c.title)} | ${md(c.message)} |`);
  if (r.recommendations.length || r.notes.length) {
    out.push("", "### How to fix", "");
    if (stack && r.recommendations.length) {
      const lang = stack === "vercel" ? "json" : stack === "nextjs" || stack === "express" ? "js" : stack === "nginx" ? "nginx" : stack === "apache" ? "apache" : "";
      out.push(`${stackLabel(stack)}:`, "", "```" + lang, renderFix(stack, r.recommendations), "```");
    } else {
      for (const rec of r.recommendations) out.push(`- \`${rec.name}: ${md(rec.value)}\``);
    }
    for (const note of r.notes) out.push(`- ${md(note)}`);
  }
  return out.join("\n");
}

function changesTerminal(comparison: Comparison, color: boolean, multiPage: boolean): string[] {
  const paint = (code: number) => (t: string) => (color ? `\x1b[${code}m${t}\x1b[0m` : t);
  const bold = paint(1);
  const dim = paint(2);
  const red = paint(31);
  const green = paint(32);
  const out = ["", bold("Changes since baseline")];
  if (!comparison.changes.length) return [...out, dim("  No changes.")];
  for (const c of [...comparison.regressions, ...comparison.improvements]) {
    const where = multiPage ? dim(` ${pathOf(c.url)}`) : "";
    const icon = c.kind === "regression" ? red("▼") : green("▲");
    out.push(`  ${icon} ${c.title}${where}  ${dim(`${c.from} → ${c.to}`)}`);
    if (c.message) out.push(`    ${dim(c.message)}`);
  }
  return out;
}

function changesMarkdown(comparison: Comparison, multiPage: boolean): string[] {
  const out = ["", "### Changes since baseline", ""];
  if (!comparison.changes.length) return [...out, "No changes."];
  out.push(`| | Check |${multiPage ? " Page |" : ""} Before | After |`, `|---|---|${multiPage ? "---|" : ""}---|---|`);
  for (const c of [...comparison.regressions, ...comparison.improvements]) {
    out.push(`| ${c.kind === "regression" ? "🔻" : "🔺"} | ${md(c.title)} |${multiPage ? ` \`${md(pathOf(c.url))}\` |` : ""} ${c.from} | ${c.to} |`);
  }
  return out;
}

function pagesTerminal(results: AuditResult[], color: boolean): string[] {
  const paint = (code: number) => (t: string) => (color ? `\x1b[${code}m${t}\x1b[0m` : t);
  const bold = paint(1);
  const dim = paint(2);
  const rows = results.map((r) => [pathOf(r.finalUrl), r.error ? "error" : r.grade, r.error ? "–" : String(r.score), r.error ? r.error : failing(r).join(", ") || "–"]);
  const widths = [0, 1, 2].map((i) => Math.max(...[["Page", "Grade", "Score"][i]!, ...rows.map((r) => r[i]!)].map((s) => [...s].length)));
  const line = (r: string[]) => `  ${r[0]!.padEnd(widths[0]!)}  ${r[1]!.padEnd(widths[1]!)}  ${r[2]!.padStart(widths[2]!)}  ${r[3]}`;
  const out = ["", bold(`Pages (${results.length})`), dim(line(["Page", "Grade", "Score", "Failing checks"])), ...rows.map(line)];
  const common = commonProblems(results).slice(0, 5);
  if (common.length) out.push("", bold("Across the site"), ...common.map((t) => `  • ${t}`));
  return out;
}

function pagesMarkdown(results: AuditResult[]): string[] {
  const out = ["", `### Pages (${results.length})`, "", "| Page | Grade | Score | Failing checks |", "|---|---|---:|---|"];
  for (const r of results) out.push(`| \`${md(pathOf(r.finalUrl))}\` | ${r.error ? "error" : r.grade} | ${r.error ? "–" : r.score} | ${md(r.error ?? (failing(r).join(", ") || "–"))} |`);
  const common = commonProblems(results).slice(0, 5);
  if (common.length) out.push("", ...common.map((t) => `- ${t}`));
  return out;
}

export function formatResults(results: AuditResult[], format: OutputFormat = "terminal", options: FormatOptions = {}): string {
  if (format === "json") return JSON.stringify(results.length === 1 ? results[0] : results, null, 2);
  if (format === "sarif") return toSarif(results);
  const color = options.color ?? false;
  const shown = options.pages ? results.slice(0, 1) : results;
  const parts = shown.map((r) => (format === "markdown" ? markdown(r, options.stack) : terminal(r, options.stack, color)));
  let text = parts.join(format === "markdown" ? "\n\n---\n\n" : "\n\n");
  const extra: string[] = [];
  if (options.pages && results.length > 1) extra.push(...(format === "markdown" ? pagesMarkdown(results) : pagesTerminal(results, color)));
  if (options.comparison) extra.push(...(format === "markdown" ? changesMarkdown(options.comparison, results.length > 1) : changesTerminal(options.comparison, color, results.length > 1)));
  if (extra.length) text += `\n${extra.join("\n")}`;
  return text;
}
