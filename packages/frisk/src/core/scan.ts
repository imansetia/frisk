import { readLocal } from "./fetch/local.js";
import { fetchGitHub, parseGitHubUrl } from "./fetch/tarball.js";
import { RULES } from "./rules/index.js";
import { score } from "./score.js";
import type { Finding, Report, Rule, Severity, SourceFile } from "./types.js";

const DOWNGRADE: Record<Severity, Severity> = { critical: "high", high: "medium", medium: "low", low: "low" };
const ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export function scanFiles(files: SourceFile[], rules: Rule[] = RULES): Finding[] {
  return files
    .flatMap((file) =>
      rules
        .filter((rule) => rule.appliesTo(file.path))
        .flatMap((rule) => rule.detect(file))
        .map((f) => ({
          ...f,
          context: file.context,
          severity: file.context === "source" ? f.severity : DOWNGRADE[f.severity],
        })),
    )
    .sort((a, b) => ORDER[a.severity] - ORDER[b.severity] || a.file.localeCompare(b.file) || a.line - b.line);
}

/** Scans a GitHub URL or a local folder. Never executes anything from the target. */
export async function scan(target: string, rules: Rule[] = RULES): Promise<Report> {
  const started = performance.now();
  const github = parseGitHubUrl(target);
  const loaded = github ? await fetchGitHub(github) : await readLocal(target);
  const findings = scanFiles(loaded.files, rules);
  return {
    target,
    ref: github?.ref,
    scannedFiles: loaded.files.length,
    skippedFiles: loaded.skipped,
    findings,
    ...score(findings),
    patches: [],
    durationMs: Math.round(performance.now() - started),
  };
}
