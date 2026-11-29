import { createHash } from "node:crypto";
import type { AuditResult, Check } from "./types.js";

declare const __VERSION__: string;
const VERSION = typeof __VERSION__ !== "undefined" ? __VERSION__ : "dev";

const HELP_URI: Record<string, string> = {
  hsts: "https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security",
  csp: "https://developer.mozilla.org/docs/Web/HTTP/CSP",
  xfo: "https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Frame-Options",
  xcto: "https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Content-Type-Options",
  referrer: "https://developer.mozilla.org/docs/Web/HTTP/Headers/Referrer-Policy",
  coop: "https://developer.mozilla.org/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy",
  cors: "https://developer.mozilla.org/docs/Web/HTTP/CORS",
  sri: "https://developer.mozilla.org/docs/Web/Security/Subresource_Integrity",
  "mixed-content": "https://developer.mozilla.org/docs/Web/Security/Mixed_content",
};

const helpFor = (id: string) => HELP_URI[id] ?? (id.startsWith("csp-") ? HELP_URI.csp : id.startsWith("cookies") ? "https://developer.mozilla.org/docs/Web/HTTP/Cookies#security" : "https://github.com/httpaudit/httpaudit#what-it-checks");

/**
 * SARIF 2.1.0 for GitHub code scanning and other CI dashboards.
 * Failed checks are errors, warnings are warnings; passing and informational checks are left out.
 */
export function toSarif(results: AuditResult[]): string {
  const findings = results.flatMap((r) => r.checks.filter((c) => c.status === "fail" || c.status === "warn").map((c) => ({ r, c })));
  const rules = new Map<string, Check>();
  for (const { c } of findings) if (!rules.has(c.id)) rules.set(c.id, c);
  const errors = results.filter((r) => r.error);

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "httpaudit",
            version: VERSION,
            informationUri: "https://github.com/httpaudit/httpaudit",
            rules: [...rules.values()].map((c) => ({
              id: c.id,
              name: c.title.replace(/[^A-Za-z0-9]+/g, ""),
              shortDescription: { text: c.title },
              helpUri: helpFor(c.id),
              properties: { tags: ["security", c.category] },
            })),
          },
        },
        results: findings.map(({ r, c }) => ({
          ruleId: c.id,
          level: c.status === "fail" ? "error" : "warning",
          message: { text: `${r.finalUrl}: ${c.message}` },
          locations: [{ physicalLocation: { artifactLocation: { uri: r.finalUrl } } }],
          partialFingerprints: { "httpaudit/v1": createHash("sha256").update(`${c.id}|${r.finalUrl}`).digest("hex").slice(0, 32) },
          properties: { points: c.score, value: c.value },
        })),
        invocations: [
          {
            executionSuccessful: errors.length === 0,
            toolExecutionNotifications: errors.map((r) => ({ level: "error", message: { text: r.error } })),
          },
        ],
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}
