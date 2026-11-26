import { readLocal } from "./fetch/local.js";
import { fetchGitHub, parseGitHubUrl } from "./fetch/tarball.js";
import { RULES } from "./rules/index.js";
import { entryPoints } from "./rules/install/package-json.js";
import { score } from "./score.js";
import { classify } from "./vfs.js";
import type { Finding, Report, Rule, Severity, SourceFile } from "./types.js";

const DOWNGRADE: Record<Severity, Severity> = { critical: "high", high: "medium", medium: "low", low: "low" };
const ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

const byPriority = (a: Finding, b: Finding) =>
  ORDER[a.severity] - ORDER[b.severity] || a.file.localeCompare(b.file) || a.line - b.line;

export function scanFiles(files: SourceFile[], rules: Rule[] = RULES): Finding[] {
  const entries = entryPoints(files);
  return files
    .map((file) => (entries.has(file.path) ? { ...file, context: "source" as const } : file))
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
    .sort(byPriority);
}

// A manifest, workflow or agent config past the size limit is never read, so it must not pass as clean.
const oversizedFindings = (paths: string[]): Finding[] =>
  paths.map((file) => ({
    ruleId: "CORE-OVERSIZED",
    module: "core",
    severity: "high",
    file,
    line: 1,
    evidence: "",
    message: "Security-relevant file is too large to scan; it may be padded to hide a payload.",
    fixable: false,
    context: classify(file),
  }));

/** Scans a GitHub URL or a local folder. Never executes anything from the target. */
export async function scan(target: string, rules: Rule[] = RULES): Promise<Report> {
  const started = performance.now();
  const github = parseGitHubUrl(target);
  if (!github && /^[a-z]+:\/\//i.test(target)) throw new Error(`Unsupported or invalid URL (only github.com/owner/repo): ${target}`);
  const loaded = github ? await fetchGitHub(github) : await readLocal(target);
  const findings = [...oversizedFindings(loaded.oversized), ...scanFiles(loaded.files, rules)].sort(byPriority);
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
