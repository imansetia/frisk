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
}

export interface Rule {
  id: string;
  module: Module;
  severity: Severity;
  appliesTo(file: SourceFile): boolean;
  detect(file: SourceFile): Omit<Finding, "context">[];
  /** Edits that fix this rule's issues, as offsets into the original `file.text`. Pure; never writes. */
  fix?(file: SourceFile, ctx: FixContext): Edit[];
}

/** Replace `file.text.slice(start, end)` with `text`. */
export interface Edit {
  start: number;
  end: number;
  text: string;
}

export interface FixContext {
  /** Latest published version per package ("npm:name" or "pypi:name"), resolved before fixing. */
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
  durationMs: number;
}
