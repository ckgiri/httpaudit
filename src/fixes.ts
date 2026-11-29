import type { Recommendation } from "./types.js";

export const STACKS = ["nextjs", "vercel", "netlify", "nginx", "apache", "express"] as const;
export type Stack = (typeof STACKS)[number];

const STACK_LABEL: Record<Stack, string> = {
  nextjs: "Next.js (next.config.js)",
  vercel: "Vercel (vercel.json)",
  netlify: "Netlify (_headers)",
  nginx: "Nginx (server block)",
  apache: "Apache (.htaccess or VirtualHost)",
  express: "Express",
};

export function stackLabel(stack: Stack): string {
  return STACK_LABEL[stack];
}

const js = (s: string) => JSON.stringify(s);

/** Paste-ready configuration that sets the recommended headers for a stack. */
export function renderFix(stack: Stack, recs: Recommendation[]): string {
  if (!recs.length) return "";
  switch (stack) {
    case "nextjs":
      return [
        "const securityHeaders = [",
        ...recs.map((r) => `  { key: ${js(r.name)}, value: ${js(r.value)} },`),
        "];",
        "",
        "module.exports = {",
        "  poweredByHeader: false,",
        "  async headers() {",
        '    return [{ source: "/(.*)", headers: securityHeaders }];',
        "  },",
        "};",
      ].join("\n");
    case "vercel":
      return JSON.stringify({ headers: [{ source: "/(.*)", headers: recs.map((r) => ({ key: r.name, value: r.value })) }] }, null, 2);
    case "netlify":
      return ["/*", ...recs.map((r) => `  ${r.name}: ${r.value}`)].join("\n");
    case "nginx":
      return recs.map((r) => `add_header ${r.name} "${r.value.replace(/"/g, '\\"')}" always;`).join("\n");
    case "apache":
      return ["<IfModule mod_headers.c>", ...recs.map((r) => `  Header always set ${r.name} "${r.value.replace(/"/g, '\\"')}"`), "</IfModule>"].join("\n");
    case "express":
      return [
        "app.disable(\"x-powered-by\");",
        "app.use((req, res, next) => {",
        ...recs.map((r) => `  res.setHeader(${js(r.name)}, ${js(r.value)});`),
        "  next();",
        "});",
      ].join("\n");
  }
}
