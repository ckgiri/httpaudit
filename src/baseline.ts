import type { AuditResult, Status } from "./types.js";

export interface Change {
  url: string;
  kind: "regression" | "improvement";
  /** Check id, or "score" for the overall score. */
  id: string;
  title: string;
  from: string;
  to: string;
  message?: string;
}

export interface Comparison {
  changes: Change[];
  regressions: Change[];
  improvements: Change[];
}

const RANK: Record<Status, number> = { pass: 0, info: 0, warn: 1, fail: 2 };
const strip = (url: string) => url.replace(/\/+$/, "");

/** Read baseline results from httpaudit's own JSON output (one result or an array). */
export function parseBaseline(json: string): AuditResult[] {
  const data = JSON.parse(json) as AuditResult | AuditResult[];
  const list = Array.isArray(data) ? data : [data];
  if (!list.every((r) => r && typeof r === "object" && Array.isArray(r.checks) && typeof r.url === "string")) {
    throw new Error("The baseline isn't httpaudit JSON output. Create one with: httpaudit <url> --format json --output baseline.json");
  }
  return list;
}

/** What got worse or better since the baseline, per page and per check. Pages missing from the baseline are skipped. */
export function compare(current: AuditResult[], baseline: AuditResult[]): Comparison {
  const changes: Change[] = [];
  for (const now of current) {
    if (now.error) continue;
    const before = baseline.find((b) => strip(b.finalUrl) === strip(now.finalUrl) || strip(b.url) === strip(now.url));
    if (!before || before.error) continue;
    const url = now.finalUrl;

    if (now.score !== before.score) {
      changes.push({
        url,
        kind: now.score < before.score ? "regression" : "improvement",
        id: "score",
        title: "Score",
        from: `${before.grade} (${before.score})`,
        to: `${now.grade} (${now.score})`,
      });
    }
    const ids = new Set([...before.checks.map((c) => c.id), ...now.checks.map((c) => c.id)]);
    for (const id of ids) {
      const a = before.checks.find((c) => c.id === id);
      const b = now.checks.find((c) => c.id === id);
      const fromRank = a ? RANK[a.status] : 0;
      const toRank = b ? RANK[b.status] : 0;
      if (fromRank === toRank) continue;
      changes.push({
        url,
        kind: toRank > fromRank ? "regression" : "improvement",
        id,
        title: (b ?? a)!.title,
        from: a?.status ?? "absent",
        to: b?.status ?? "absent",
        message: b && toRank > fromRank ? b.message : undefined,
      });
    }
  }
  return { changes, regressions: changes.filter((c) => c.kind === "regression"), improvements: changes.filter((c) => c.kind === "improvement") };
}
