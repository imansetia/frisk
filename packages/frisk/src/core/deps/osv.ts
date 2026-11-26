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
  /** Vulnerability ids per package (same order as `packages`), and how many results OSV cut short. */
  query(packages: { ecosystem: string; name: string; version: string }[]): Promise<{ ids: string[][]; truncated: number }>;
  advisory(id: string, signal?: AbortSignal): Promise<Advisory | null>;
}

const API = "https://api.osv.dev/v1";
const TIMEOUT_MS = 20_000;
const BATCH = 1000; // OSV's querybatch limit
const MAX_PACKAGES = 5000;
const MAX_ADVISORIES = 200;
// Severity details are best effort: after this budget the remaining advisories count as medium and in-flight
// requests are cancelled, so a big monorepo cannot stretch the scan to minutes.
const DETAIL_BUDGET_MS = 8000;
const PARALLEL = 10;

const GHSA_SEVERITY: Record<string, Severity> = { CRITICAL: "critical", HIGH: "high", MODERATE: "medium", MEDIUM: "medium", LOW: "low" };

/** The public OSV.dev API. Only package names and versions are sent, never file contents. */
export const osvApi: OsvClient = {
  async query(packages) {
    const ids: string[][] = [];
    let truncated = 0;
    for (let i = 0; i < packages.length; i += BATCH) {
      const queries = packages.slice(i, i + BATCH).map((p) => ({ package: { ecosystem: p.ecosystem, name: p.name }, version: p.version }));
      const res = await fetch(`${API}/querybatch`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ queries }),
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      if (!res.ok) throw new Error(`OSV returned HTTP ${res.status}`);
      const data = (await res.json()) as { results?: { vulns?: { id?: unknown }[]; next_page_token?: unknown }[] };
      // A 200 with the wrong shape (proxy page, API change) must fail loudly, not read as "no vulnerabilities".
      if (!Array.isArray(data.results) || data.results.length !== queries.length) throw new Error("OSV returned an unexpected response");
      for (const r of data.results) {
        ids.push((Array.isArray(r?.vulns) ? r.vulns : []).flatMap((v) => (typeof v?.id === "string" ? [v.id] : [])));
        if (r?.next_page_token) truncated++;
      }
    }
    return { ids, truncated };
  },
  async advisory(id, signal) {
    const timeout = AbortSignal.timeout(TIMEOUT_MS);
    const res = await fetch(`${API}/vulns/${encodeURIComponent(id)}`, { signal: signal ? AbortSignal.any([signal, timeout]) : timeout });
    if (!res.ok) return null;
    const v = (await res.json()) as { id?: string; aliases?: string[]; summary?: string; database_specific?: { severity?: string } };
    // GitHub-reviewed advisories carry a severity derived from CVSS; others are left unknown.
    const label = v.database_specific?.severity?.toUpperCase() ?? "";
    return { id: v.id ?? id, aliases: Array.isArray(v.aliases) ? v.aliases : [], summary: v.summary ?? "", severity: GHSA_SEVERITY[label] ?? null };
  },
};

const ORDER: Severity[] = ["low", "medium", "high", "critical"];
const worst = (a: Severity, b: Severity) => (ORDER.indexOf(a) >= ORDER.indexOf(b) ? a : b);
const DOWNGRADE: Record<Severity, Severity> = { critical: "high", high: "medium", medium: "low", low: "low" };
// OpenSSF Malicious Packages: the package itself is malware, not a bug in it.
const isMalware = (id: string) => id.startsWith("MAL-");

/** Advisory details for `ids`, PARALLEL at a time, until the budget runs out; in-flight requests are then aborted. */
async function details(client: OsvClient, ids: string[]): Promise<Map<string, Advisory | null>> {
  const stop = new AbortController();
  const timer = setTimeout(() => stop.abort(), DETAIL_BUDGET_MS);
  timer.unref();
  const out = new Map<string, Advisory | null>();
  try {
    for (let i = 0; i < ids.length && !stop.signal.aborted; i += PARALLEL) {
      const batch = ids.slice(i, i + PARALLEL);
      const got = await Promise.all(batch.map((id) => client.advisory(id, stop.signal).catch(() => null)));
      batch.forEach((id, j) => out.set(id, got[j]));
    }
  } finally {
    clearTimeout(timer);
  }
  return out;
}

type Resolved = Dependency & { version: string };

/**
 * M4-VULN and M4-MALWARE: known vulnerabilities and known-malicious packages in declared or locked dependency
 * versions, looked up on OSV. Returns findings without file context (scan() adds it) and notes about gaps.
 */
export async function vulnFindings(files: SourceFile[], client: OsvClient): Promise<{ findings: Omit<Finding, "context">[]; notes: string[] }> {
  const deps = dependencies(files).filter((d): d is Resolved => d.version !== null);
  if (!deps.length) return { findings: [], notes: [] };
  const key = (d: Dependency) => `${d.ecosystem}|${d.name}|${d.version}`;
  // One query per package version; if any occurrence is an exact pin, keep that one so details are fetched.
  const byKey = new Map<string, Resolved>();
  for (const d of deps) if (!byKey.has(key(d)) || (byKey.get(key(d))!.approximate && !d.approximate)) byKey.set(key(d), d);
  const unique = [...byKey.values()];
  const notes: string[] = [];
  const asked = unique.slice(0, MAX_PACKAGES);
  if (unique.length > asked.length) notes.push(`Dependency check covered the first ${MAX_PACKAGES} of ${unique.length} package versions.`);

  const { ids, truncated } = await client.query(asked);
  if (truncated) notes.push(`OSV returned partial results for ${truncated} package(s); some advisories may be missing.`);
  const idsByKey = new Map(asked.map((d, i) => [key(d), ids[i] ?? []]));
  // Severity details only matter for exact versions (a range-estimated version is low anyway) and not for malware.
  const wanted = [...new Set(asked.filter((d) => !d.approximate).flatMap((d) => idsByKey.get(key(d)) ?? []).filter((id) => !isMalware(id)))];
  const detailed = wanted.slice(0, MAX_ADVISORIES);
  const advisories = await details(client, detailed);
  const missing = wanted.length - [...advisories.values()].filter(Boolean).length;
  if (missing > 0) notes.push(`Severity details were unavailable for ${missing} of ${wanted.length} advisories; those count as medium.`);

  const findings = deps.flatMap((d): Omit<Finding, "context">[] => {
    const vulnIds = idsByKey.get(key(d)) ?? [];
    const malware = vulnIds.filter(isMalware);
    const vulns = vulnIds.filter((id) => !isMalware(id));
    const out: Omit<Finding, "context">[] = [];
    if (malware.length) {
      // Known malware is an attack, not a risk: critical, no cap, no dev/range/sub-package downgrade.
      out.push({
        ruleId: "M4-MALWARE",
        module: "install",
        severity: "critical",
        file: d.file,
        line: d.line,
        evidence: `${d.name}@${d.version}: ${malware.slice(0, 3).join(", ")}`,
        message: `${d.name} is a known malicious package (OpenSSF Malicious Packages). Remove it and treat any machine that installed it as compromised.`,
        fixable: false,
      });
    }
    if (!vulns.length) return out;
    const info = vulns.map((id) => advisories.get(id) ?? null);
    // Unknown severity counts as medium: known-vulnerable, impact not rated. A version estimated from a range
    // (no lockfile) is low: the installed version is usually newer and often already fixed.
    const rated = d.approximate ? "low" : info.reduce<Severity>((s, a) => worst(s, a?.severity ?? "medium"), "low");
    // Capped at high: a vulnerable dependency makes a repo risky, not hostile (decision 26 Nov). Dev dependencies
    // and manifests outside the repo root (docs sites, playgrounds, sub-packages) are each one level lower.
    let severity: Severity = rated === "critical" ? "high" : rated;
    if (d.dev) severity = DOWNGRADE[severity];
    if (posix.dirname(d.file) !== ".") severity = DOWNGRADE[severity];
    const names = vulns.map((id, i) => info[i]?.aliases.find((a) => a.startsWith("CVE-")) ?? id);
    const summary = info.find((a) => a?.severity === rated && a.summary)?.summary;
    out.push({
      ruleId: "M4-VULN",
      module: "deps",
      severity,
      file: d.file,
      line: d.line,
      evidence: `${d.name}@${d.version}: ${names.slice(0, 3).join(", ")}${names.length > 3 ? ` (+${names.length - 3})` : ""}`,
      message:
        `${vulns.length} known vulnerabilit${vulns.length === 1 ? "y" : "ies"} in ${d.name}@${d.version}${summary ? ` (worst: ${summary})` : ""}` +
        `${rated === "critical" ? "; rated critical upstream" : ""}${d.dev ? "; dev dependency" : ""}${posix.dirname(d.file) !== "." ? "; outside the repo root" : ""}${d.approximate ? "; version estimated as the lowest the range allows" : ""}.`,
      fixable: false,
    });
    return out;
  });
  return { findings, notes };
}
