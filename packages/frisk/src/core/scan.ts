import { type AiProvider, aiTriage } from "./ai/triage.js";
import { type OsvClient, osvApi, vulnFindings } from "./deps/osv.js";
import { readLocal } from "./fetch/local.js";
import { fetchGitHub, parseGitHubUrl } from "./fetch/tarball.js";
import { buildPatches } from "./patch/index.js";
import type { ResolveVersion } from "./patch/registry.js";
import { RULES } from "./rules/index.js";
import { isClaudeSettings, isMcpConfig, parseJsonc } from "./rules/agent/files.js";
import { entryPoints, readPackage } from "./rules/install/package-json.js";
import { score } from "./score.js";
import { classify, isSensitivePath } from "./vfs.js";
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
        .filter((rule) => rule.appliesTo(file))
        .flatMap((rule) => rule.detect(file))
        .map((f) => ({
          ...f,
          context: file.context,
          severity: file.context === "source" ? f.severity : DOWNGRADE[f.severity],
        })),
    )
    .sort(byPriority);
}

// A manifest, workflow, agent config, install-hook target or installer script past the size limit is never read,
// so it must not pass as clean. Big bundled main/bin files are normal and stay a plain skip.
const oversizedFindings = (paths: string[], installTargets: Set<string>): Finding[] =>
  paths
    .filter((p) => isSensitivePath(p) || installTargets.has(p) || /\.(sh|ps1|bat|cmd)$/i.test(p))
    .map((file) => ({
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

export interface ScanOptions {
  /** Online lookups for patches (npm/PyPI versions, action commit SHAs). Off by default (network). */
  resolveVersions?: ResolveVersion;
  /** Vulnerability database for M4-VULN. Default: the public OSV.dev API; null skips the check (offline). */
  osv?: OsvClient | null;
  /** AI triage (SPEC §7): sends masked snippets around the findings to this model. Off by default. */
  ai?: AiProvider;
}

/** M4-VULN findings with file context and the usual test/generated downgrade, plus notes on what was skipped. */
async function dependencyFindings(files: SourceFile[], osv: OsvClient | null): Promise<{ findings: Finding[]; notes: string[] }> {
  if (!osv) return { findings: [], notes: ["Dependency vulnerability check skipped (offline)."] };
  try {
    const { findings, notes } = await vulnFindings(files, osv);
    const context = new Map(files.map((f) => [f.path, f.context]));
    return {
      findings: findings.map((f) => {
        const ctx = context.get(f.file) ?? "source";
        return { ...f, context: ctx, severity: ctx === "source" ? f.severity : DOWNGRADE[f.severity] };
      }),
      notes,
    };
  } catch (err) {
    // A failed lookup must not read as "no vulnerabilities".
    return { findings: [], notes: [`Dependency vulnerability check failed: ${err instanceof Error ? err.message : String(err)}`] };
  }
}

/**
 * Install manifests and agent configs that do not parse were not checked by their rules. Say so, so a file the
 * rules could not read is never mistaken for a clean one (R-83). Test and generated files are left out: broken
 * JSON is common in fixtures.
 */
function unparsedNotes(files: SourceFile[]): string[] {
  const bad = files
    .filter((f) => f.context === "source")
    .filter((f) => (/(^|\/)package\.json$/.test(f.path) && !readPackage(f)) || ((isMcpConfig(f) || isClaudeSettings(f)) && !parseJsonc(f)))
    .map((f) => f.path);
  if (!bad.length) return [];
  return [`These JSON configs could not be parsed and were not checked: ${bad.slice(0, 5).join(", ")}${bad.length > 5 ? ` (+${bad.length - 5} more)` : ""}.`];
}

/** Scans a GitHub URL or a local folder. Never executes anything from the target. */
export async function scan(target: string, rules: Rule[] = RULES, options: ScanOptions = {}): Promise<Report> {
  const started = performance.now();
  const github = parseGitHubUrl(target);
  if (!github && /^[a-z]+:\/\//i.test(target)) throw new Error(`Unsupported or invalid URL (only github.com/owner/repo): ${target}`);
  const loaded = github ? await fetchGitHub(github) : await readLocal(target);
  const deps = await dependencyFindings(loaded.files, options.osv === undefined ? osvApi : options.osv);
  const findings = [
    ...oversizedFindings(loaded.oversized, entryPoints(loaded.files, true)),
    ...scanFiles(loaded.files, rules),
    ...deps.findings,
  ].sort(byPriority);
  const triage = options.ai ? await aiTriage(loaded.files, findings, options.ai) : { ai: undefined, notes: [] };
  return {
    target,
    ref: github?.ref,
    scannedFiles: loaded.files.length,
    skippedFiles: loaded.skipped,
    findings,
    ...score(findings),
    patches: await buildPatches(loaded.files, findings, rules, options.resolveVersions),
    notes: [...(loaded.notes ?? []), ...unparsedNotes(loaded.files), ...deps.notes, ...triage.notes],
    durationMs: Math.round(performance.now() - started),
    ...(triage.ai ? { ai: triage.ai } : {}),
  };
}
