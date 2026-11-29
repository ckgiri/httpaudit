import { renderFix, stackLabel, type Stack } from "./fixes.js";
import type { AuditResult, Check, Hop } from "./types.js";

export type OutputFormat = "terminal" | "markdown" | "json";

const ICON: Record<Check["status"], string> = { pass: "✓", warn: "⚠", fail: "✗", info: "•" };
const SECTION: Array<[Check["category"][], string]> = [
  [["transport"], "HTTPS & redirects"],
  [["headers", "csp"], "Security headers"],
  [["cookies"], "Cookies"],
  [["cors"], "CORS"],
  [["content"], "Page content"],
  [["tls"], "TLS"],
  [["disclosure"], "Disclosure"],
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

export function formatResults(results: AuditResult[], format: OutputFormat = "terminal", options: { stack?: Stack; color?: boolean } = {}): string {
  if (format === "json") return JSON.stringify(results.length === 1 ? results[0] : results, null, 2);
  const parts = results.map((r) => (format === "markdown" ? markdown(r, options.stack) : terminal(r, options.stack, options.color ?? false)));
  return parts.join(format === "markdown" ? "\n\n---\n\n" : "\n\n");
}
