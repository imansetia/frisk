import type { Finding, Severity, Verdict } from "./types.js";

const PENALTY: Record<Severity, number> = { critical: 40, high: 20, medium: 8, low: 2 };

/** 100 minus one penalty per unique (rule, file). Any critical finding is DANGEROUS regardless of score. */
export function score(findings: Finding[]): { score: number; verdict: Verdict } {
  const unique = new Map<string, Severity>();
  for (const f of findings) {
    const key = `${f.ruleId}\0${f.file}`;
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
