// Regenerate the README screenshots from real httpaudit output (needs network).
// Usage: npm run screenshots
import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const root = new URL("..", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
const docs = join(root, "docs");
const cli = join(root, "dist", "cli.js");

const env = { ...process.env, FORCE_COLOR: "1" };
delete env.NO_COLOR; // some shells set it; screenshots need color
const capture = (args) => {
  try {
    return execFileSync(process.execPath, [cli, ...args], { encoding: "utf8", env }).trimEnd();
  } catch (error) {
    if (error.stdout) return String(error.stdout).trimEnd(); // --fail-under exits 1
    throw error;
  }
};

const COLORS = { fg: "#e6edf3", dim: "#8b949e", red: "#ff7b72", green: "#7ee787", yellow: "#e3b341", prompt: "#7ee787", bg: "#0d1117", bar: "#161b22" };
const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

function toSvg(command, output, title) {
  const rows = [`\u0000$ ${command}`, "", ...output.split("\n")];
  const visible = (s) => s.replace(/\x1b\[[0-9;]*m/g, "").replace(/^\u0000/, "");
  const charW = 8.43;
  const lineH = 20;
  const padX = 20;
  const top = 52;
  const width = Math.ceil(Math.max(...rows.map((r) => [...visible(r)].length)) * charW + padX * 2);
  const height = top + rows.length * lineH + 18;
  const body = rows
    .map((row, i) => {
      const y = top + i * lineH;
      if (row.startsWith("\u0000")) return `<text x="${padX}" y="${y}"><tspan fill="${COLORS.prompt}">$</tspan><tspan fill="${COLORS.fg}">${esc(row.slice(2))}</tspan></text>`;
      let style = {};
      const spans = [];
      for (const part of row.split(/(\x1b\[[0-9;]*m)/)) {
        const m = /^\x1b\[([0-9;]*)m$/.exec(part);
        if (m) {
          for (const code of m[1].split(";")) {
            if (code === "0" || code === "") style = {};
            else if (code === "1") style.bold = true;
            else if (code === "2") style.dim = true;
            else if (code === "31") style.color = COLORS.red;
            else if (code === "32") style.color = COLORS.green;
            else if (code === "33") style.color = COLORS.yellow;
          }
          continue;
        }
        if (!part) continue;
        const fill = style.color ?? (style.dim ? COLORS.dim : COLORS.fg);
        spans.push(`<tspan fill="${fill}"${style.bold ? ' font-weight="700"' : ""}>${esc(part)}</tspan>`);
      }
      return `<text x="${padX}" y="${y}">${spans.join("")}</text>`;
    })
    .join("\n    ");
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="${esc(title)}">
  <rect width="${width}" height="${height}" rx="10" fill="${COLORS.bg}"/>
  <rect width="${width}" height="34" rx="10" fill="${COLORS.bar}"/>
  <rect y="24" width="${width}" height="10" fill="${COLORS.bar}"/>
  <circle cx="20" cy="17" r="6" fill="#ff5f57"/><circle cx="40" cy="17" r="6" fill="#febc2e"/><circle cx="60" cy="17" r="6" fill="#28c840"/>
  <text x="${width / 2}" y="22" text-anchor="middle" fill="${COLORS.dim}" font-family="ui-sans-serif, -apple-system, 'Segoe UI', sans-serif" font-size="12">${esc(title)}</text>
  <g font-family="ui-monospace, 'SF Mono', Menlo, Consolas, 'DejaVu Sans Mono', monospace" font-size="14" xml:space="preserve">
    ${body}
  </g>
</svg>
`;
}

mkdirSync(docs, { recursive: true });
const shots = [
  { file: "report.svg", title: "httpaudit: a site that needs work", command: "npx httpaudit example.com", args: ["example.com"] },
  { file: "a-plus.svg", title: "httpaudit: an A+ site", command: "npx httpaudit github.com", args: ["github.com"] },
];
for (const shot of shots) {
  writeFileSync(join(docs, shot.file), toSvg(shot.command, capture(shot.args), shot.title));
  console.log(`wrote docs/${shot.file}`);
}
