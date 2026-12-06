import type { Finding, Severity, Verdict } from "./types.js";

const PENALTY: Record<Severity, number> = { critical: 40, high: 20, medium: 8, low: 2 };
// Vulnerable dependencies are a risk, not an attack: one penalty for the whole repo (its worst case), so a
// monorepo with dozens of manifests is not pushed to DANGEROUS by stale docs/playground apps (decision 26 Nov).
// Hygiene findings (low) count once too, so a repo with many workflows or packages is not sunk by them.
const REPO_WIDE = new Set(["M4-VULN", "M3-UNPINNED-ACTION", "M3-NO-PERMISSIONS", "M1-HOOK-PRESENT"]);

/**
 * 100 minus one penalty per unique (rule, file). A link counts as the file it points to, so AGENTS.md -> CLAUDE.md
 * is one penalty, not two (audit #7, R-91). Any critical finding is DANGEROUS regardless of score.
 */
export function score(findings: Finding[]): { score: number; verdict: Verdict } {
  const unique = new Map<string, Severity>();
  for (const f of findings) {
    const key = REPO_WIDE.has(f.ruleId) ? f.ruleId : `${f.ruleId}\0${f.linkOf ?? f.file}`;
    const prev = unique.get(key);
    if (!prev || PENALTY[f.severity] > PENALTY[prev]) unique.set(key, f.severity);
  }
  const severities = [...unique.values()];
  const value = Math.max(0, 100 - severities.reduce((sum, s) => sum + PENALTY[s], 0));
  const verdict: Verdict =
    severities.includes("critical") || value < 50
      ? "DANGEROUS"
      : value < 80 || severities.includes("high")
        ? "CAUTION"
        : "SAFE";
  return { score: value, verdict };
}
