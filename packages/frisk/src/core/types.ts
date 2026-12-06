export type Severity = "critical" | "high" | "medium" | "low";
export type Module = "core" | "install" | "agent" | "actions" | "secrets" | "deps";
export type Verdict = "SAFE" | "CAUTION" | "DANGEROUS";
/** test = tests/fixtures/examples; generated = dist/build/vendor/minified. Both get one severity level lower. */
export type FileContext = "source" | "test" | "generated";

export interface SourceFile {
  path: string; // relative, forward slashes
  text: string;
  lines: string[];
  context: FileContext;
  /** The file starts with a UTF-8 BOM, which `text` leaves out; patches put it back so they apply to the real file. */
  utf8Bom?: true;
  /** This path is a link; the content is that of this file in the repo. Scored as that file, never patched. */
  linkOf?: string;
}

export interface Finding {
  ruleId: string;
  module: Module;
  severity: Severity;
  file: string;
  line: number; // 1-based
  evidence: string; // secrets must already be masked
  message: string;
  fixable: boolean;
  context: FileContext;
  /** Set when `file` is a link: the real file the finding is in. */
  linkOf?: string;
}

export interface Rule {
  id: string;
  module: Module;
  severity: Severity;
  appliesTo(file: SourceFile): boolean;
  detect(file: SourceFile): Omit<Finding, "context">[];
  /** Edits that fix this rule's issues, as offsets into the original `file.text`. Pure; never writes. */
  fix?(file: SourceFile, ctx: FixContext): Edit[];
  /** Online facts the fix needs (latest versions, commit SHAs); resolved by the patcher only when allowed. */
  lookups?(file: SourceFile): Lookup[];
}

export type Registry = "npm" | "pypi" | "github";
/** npm/pypi: a package name → its latest version. github: "owner/repo@ref" → the commit SHA the ref points to. */
export interface Lookup {
  registry: Registry;
  name: string;
}

/** Replace `file.text.slice(start, end)` with `text`. */
export interface Edit {
  start: number;
  end: number;
  text: string;
}

export interface FixContext {
  /** Resolved lookups by "registry:name" (e.g. "npm:pkg" → "1.2.3", "github:o/r@v4" → commit SHA). */
  versions: Map<string, string>;
}

export interface Patch {
  file: string;
  diff: string;
  ruleIds: string[];
}

export interface Loaded {
  files: SourceFile[];
  skipped: number;
  oversized: string[]; // files skipped for size; scan() decides which of them matter
  notes?: string[]; // e.g. a sensitive file that links out of the repository
}

export interface Report {
  target: string;
  ref?: string;
  scannedFiles: number;
  skippedFiles: number;
  findings: Finding[];
  score: number;
  verdict: Verdict;
  patches: Patch[];
  /** Checks that were skipped or partial, so a clean result is not mistaken for a full one. */
  notes: string[];
  durationMs: number;
  /** Optional AI triage (`--ai`). Annotations only: it never changes findings, score or verdict. */
  ai?: AiReport;
}

export interface AiReport {
  model: string;
  summary: string;
  /** `index` is the position in Report.findings, so two findings on the same line never share a label. */
  triage: { index: number; ruleId: string; file: string; line: number; label: "real" | "likely_fp"; reason: string }[];
}
