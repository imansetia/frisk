import { posix } from "node:path";
import { type Dependency, dependencies } from "../rules/deps/manifests.js";
import type { Finding, Severity, SourceFile } from "../types.js";

export interface Advisory {
  id: string;
  aliases: string[];
  summary: string;
  severity: Severity | null;
}

/** The two OSV calls Frisk makes. Swappable so tests run offline with recorded answers. */
export interface OsvClient {
  /** Vulnerability ids per package, in the same order as `packages`. */
  query(packages: { ecosystem: string; name: string; version: string }[]): Promise<string[][]>;
  advisory(id: string): Promise<Advisory | null>;
}

const API = "https://api.osv.dev/v1";
const TIMEOUT_MS = 20_000;
const BATCH = 1000; // OSV's querybatch limit
const MAX_PACKAGES = 5000;
const MAX_ADVISORIES = 200;
// Severity details are best effort: after this budget the remaining advisories count as medium, so a big
// monorepo cannot stretch the scan to minutes.
const DETAIL_BUDGET_MS = 8000;
const PARALLEL = 10;

const GHSA_SEVERITY: Record<string, Severity> = { CRITICAL: "critical", HIGH: "high", MODERATE: "medium", MEDIUM: "medium", LOW: "low" };

/** The public OSV.dev API. Only package names and versions are sent, never file contents. */
export const osvApi: OsvClient = {
  async query(packages) {
    const out: string[][] = [];
    for (let i = 0; i < packages.length; i += BATCH) {
      const queries = packages.slice(i, i + BATCH).map((p) => ({ package: { ecosystem: p.ecosystem, name: p.name }, version: p.version }));
      const res = await fetch(`${API}/querybatch`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ queries }),
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      if (!res.ok) throw new Error(`OSV returned HTTP ${res.status}`);
      const data = (await res.json()) as { results?: { vulns?: { id?: unknown }[] }[] };
      for (let j = 0; j < queries.length; j++) {
        out.push((data.results?.[j]?.vulns ?? []).flatMap((v) => (typeof v.id === "string" ? [v.id] : [])));
      }
    }
    return out;
  },
  async advisory(id) {
    const res = await fetch(`${API}/vulns/${encodeURIComponent(id)}`, { signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (!res.ok) return null;
    const v = (await res.json()) as { id?: string; aliases?: string[]; summary?: string; database_specific?: { severity?: string } };
    // GitHub-reviewed advisories carry a severity derived from CVSS; others are left unknown.
    const label = v.database_specific?.severity?.toUpperCase() ?? "";
    return { id: v.id ?? id, aliases: Array.isArray(v.aliases) ? v.aliases : [], summary: v.summary ?? "", severity: GHSA_SEVERITY[label] ?? null };
  },
};

const ORDER: Severity[] = ["low", "medium", "high", "critical"];
const worst = (a: Severity, b: Severity) => (ORDER.indexOf(a) >= ORDER.indexOf(b) ? a : b);
const DEV_DOWNGRADE: Record<Severity, Severity> = { critical: "high", high: "medium", medium: "low", low: "low" };

/** Runs `fn` over `items` `size` at a time until `deadline`; items not reached get null. */
async function inBatches<T, R>(items: T[], size: number, deadline: number, fn: (t: T) => Promise<R>): Promise<(R | null)[]> {
  const out: (R | null)[] = [];
  for (let i = 0; i < items.length; i += size) {
    const left = deadline - Date.now();
    if (left <= 0) break;
    const timeout = new Promise<null>((resolve) => setTimeout(resolve, left, null).unref());
    out.push(...(await Promise.all(items.slice(i, i + size).map((t) => Promise.race([fn(t), timeout])))));
  }
  return [...out, ...Array<null>(items.length - out.length).fill(null)];
}

/**
 * M4-VULN: known vulnerabilities in declared or locked dependency versions, looked up on OSV.
 * Returns findings without file context (scan() adds it) and notes about anything skipped.
 */
export async function vulnFindings(files: SourceFile[], client: OsvClient): Promise<{ findings: Omit<Finding, "context">[]; notes: string[] }> {
  const deps = dependencies(files);
  if (!deps.length) return { findings: [], notes: [] };
  const key = (d: Dependency) => `${d.ecosystem}|${d.name}|${d.version}`;
  const unique = [...new Map(deps.map((d) => [key(d), d])).values()];
  const notes: string[] = [];
  const asked = unique.slice(0, MAX_PACKAGES);
  if (unique.length > asked.length) notes.push(`Dependency check covered the first ${MAX_PACKAGES} of ${unique.length} package versions.`);

  const ids = await client.query(asked);
  const idsByKey = new Map(asked.map((d, i) => [key(d), ids[i] ?? []]));
  // Severity details only matter for exact (locked or ==) versions: a range-estimated version is reported as low anyway.
  const allIds = [...new Set(asked.filter((d) => !d.approximate).flatMap((d) => idsByKey.get(key(d)) ?? []))];
  const detailed = allIds.slice(0, MAX_ADVISORIES);
  const looked = await inBatches(detailed, PARALLEL, Date.now() + DETAIL_BUDGET_MS, (id) => client.advisory(id).catch(() => null));
  const advisories = new Map(detailed.map((id, i) => [id, looked[i]] as const));
  const missing = allIds.length - looked.filter(Boolean).length;
  if (missing > 0) notes.push(`Severity details were unavailable for ${missing} of ${allIds.length} advisories; those count as medium.`);

  const findings = deps.flatMap((d): Omit<Finding, "context">[] => {
    const vulnIds = idsByKey.get(key(d)) ?? [];
    if (!vulnIds.length) return [];
    const details = vulnIds.map((id) => advisories.get(id) ?? null);
    // Unknown severity counts as medium: known-vulnerable, impact not rated. A version estimated from a range
    // (no lockfile) is low: the installed version is usually newer and often already fixed.
    const rated = d.approximate ? "low" : details.reduce<Severity>((s, a) => worst(s, a?.severity ?? "medium"), "low");
    // Capped at high: a vulnerable dependency makes a repo risky, not hostile (decision 26 Nov). Dev dependencies
    // and manifests outside the repo root (docs sites, playgrounds, sub-packages) are each one level lower.
    let severity: Severity = rated === "critical" ? "high" : rated;
    if (d.dev) severity = DEV_DOWNGRADE[severity];
    if (posix.dirname(d.file) !== ".") severity = DEV_DOWNGRADE[severity];
    const top = rated;
    const names = vulnIds.map((id, i) => details[i]?.aliases.find((a) => a.startsWith("CVE-")) ?? id);
    const summary = details.find((a) => a?.severity === top && a.summary)?.summary;
    return [{
      ruleId: "M4-VULN",
      module: "deps",
      severity,
      file: d.file,
      line: d.line,
      evidence: `${d.name}@${d.version}: ${names.slice(0, 3).join(", ")}${names.length > 3 ? ` (+${names.length - 3})` : ""}`,
      message:
        `${vulnIds.length} known vulnerabilit${vulnIds.length === 1 ? "y" : "ies"} in ${d.name}@${d.version}${summary ? ` (worst: ${summary})` : ""}` +
        `${rated === "critical" ? "; rated critical upstream" : ""}${d.dev ? "; dev dependency" : ""}${posix.dirname(d.file) !== "." ? "; outside the repo root" : ""}${d.approximate ? "; version estimated as the lowest the range allows" : ""}.`,
      fixable: false,
    }];
  });
  return { findings, notes };
}
