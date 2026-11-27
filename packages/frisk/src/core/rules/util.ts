import type { Finding, Rule, Severity, SourceFile } from "../types.js";

/** Comment syntax family of a file, from its extension or, for extensionless scripts, its shebang. */
export type Lang = "slash" | "python" | "hash" | "powershell" | "batch" | "text";

export function lang(file: SourceFile): Lang {
  const p = file.path;
  if (/\.([cm]?[jt]sx?|jsonc?|php)$/i.test(p)) return "slash";
  if (/\.pyw?$/i.test(p)) return "python";
  if (/\.(ps1|psm1)$/i.test(p)) return "powershell";
  if (/\.(bat|cmd)$/i.test(p)) return "batch";
  if (/\.(sh|bash|zsh|rb|pl|ya?ml|toml|mk)$/i.test(p) || /(^|\/)(Makefile|GNUmakefile|Dockerfile[^/]*|[^/]+\.dockerfile)$/i.test(p)) {
    return "hash";
  }
  // A real shebang names a path (`#!/usr/bin/env node`); Rust's `#![allow(...)]` attribute is not one.
  const shebang = /^#!\s*\//.test(file.lines[0] ?? "") ? file.lines[0] : "";
  if (/\b(node|deno|bun|tsx|ts-node)\b/.test(shebang)) return "slash";
  if (/\bpython/.test(shebang)) return "python";
  if (/\b(pwsh|powershell)\b/.test(shebang)) return "powershell";
  return shebang ? "hash" : "text";
}

/** Executable scripts and source code (including extensionless shebang scripts), not docs or data files. */
export const isScript = (file: SourceFile) => lang(file) !== "text" && !/\.(jsonc?|ya?ml|toml)$/i.test(file.path);

/** Shell-like scripts: sh/bash/zsh, PowerShell, batch, Makefiles, Dockerfiles, and shebang scripts for those. */
export const isShellScript = (file: SourceFile) =>
  ["hash", "powershell", "batch"].includes(lang(file)) && !/\.(rb|pl|ya?ml|toml)$/i.test(file.path);

// Each regex matches comments (group 1) and string literals; strings are kept so `#` or `//` inside them is not a comment.
// JS/TS regex literals (group 2) are blanked too: they are patterns, never executed, and a scanner's own rules
// (/\.ssh\//, /fetch\(/) would otherwise read as the attack they describe.
// shortcut: regex literals are told apart from division by the preceding token only; a real lexer would be exact.
const SYNTAX: Record<Exclude<Lang, "text">, RegExp> = {
  slash:
    /(\/\*[\s\S]*?\*\/|\/\/[^\n]*)|"(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[\s\S]|[^'\\\n])*'|`(?:\\[\s\S]|[^`\\])*`|((?<=(?:^|[(,=:[!&|?{};]|\breturn)\s*)\/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n[])+\/[dgimsuyv]*)/gm,
  python: /(#[^\n]*)|"""[\s\S]*?"""|'''[\s\S]*?'''|"(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[\s\S]|[^'\\\n])*'/g,
  hash: /((?<=^|[\s;&|()])#[^\n]*)|"(?:\\[\s\S]|[^"\\])*"|'[^'\n]*'/gm,
  powershell: /(<#[\s\S]*?#>|(?<=^|[\s;|(])#[^\n]*)|"(?:`[\s\S]|[^"`])*"|'[^'\n]*'/gm,
  batch: /(^[ \t]*(?:@?rem\b|::)[^\n]*)/gim,
};

const textCache = new WeakMap<SourceFile, string>();
const linesCache = new WeakMap<SourceFile, string[]>();

/** The whole file with comments blanked to spaces: same length and offsets as `file.text`. */
export function codeText(file: SourceFile): string {
  let text = textCache.get(file);
  if (text === undefined) {
    const l = lang(file);
    // Group 2 exists only in the slash syntax; elsewhere the third callback argument is the match offset.
    const blank = (m: string, comment?: string, regex?: unknown) =>
      comment || (l === "slash" && typeof regex === "string") ? m.replace(/[^\r\n]/g, " ") : m;
    text = l === "text" ? file.text : file.text.replace(SYNTAX[l], blank);
    textCache.set(file, text);
  }
  return text;
}

/**
 * The file's lines with comments blanked to spaces. Line count and column positions match `file.lines`,
 * so rules match on code but quote evidence from the original line.
 */
export function codeLines(file: SourceFile): string[] {
  let lines = linesCache.get(file);
  if (!lines) {
    lines = codeText(file).split("\n").map((s) => s.replace(/\r$/, ""));
    linesCache.set(file, lines);
  }
  return lines;
}

/** 1-based line of a character offset. */
export const lineAt = (text: string, offset: number) => {
  let line = 1;
  for (let i = text.indexOf("\n"); i !== -1 && i < offset; i = text.indexOf("\n", i + 1)) line++;
  return line;
};

/** Up to `width` characters of `line` around `index`, so a 1 MB minified line yields a readable snippet. */
export function snippet(line: string, index = 0, width = 160): string {
  const start = Math.max(0, index - 40);
  const cut = line.slice(start, start + width).trim();
  return (start > 0 ? "…" : "") + cut + (start + width < line.length ? "…" : "");
}

/** Masks a secret for display: first 4 characters, an ellipsis, last 2. */
export const mask = (secret: string) => (secret.length <= 8 ? "****" : `${secret.slice(0, 4)}…${secret.slice(-2)}`);

/** Well-known credential formats: GitHub, OpenAI/Anthropic, Stripe, Slack, AWS, Google, GitLab, npm, Hugging Face, PyPI. */
export const SECRET_TOKEN =
  /\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}|[sr]k_live_\w{16,}|xox[abposr]-[\w-]{10,}|A[KS]IA[0-9A-Z]{16}|AIza[\w-]{30,}|glpat-[\w-]{20,}|npm_\w{30,}|hf_[A-Za-z0-9]{34,}|pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})/g;

/**
 * Masks credentials anywhere in evidence: URL user:password, secret-looking query parameters,
 * Bearer/Basic/token headers and well-known token formats. Applied to every finding.
 */
export const redactSecrets = (s: string) =>
  s
    .replace(/(\/\/[^/\s:@]+:)[^@\s/]+@/g, "$1****@")
    .replace(/([?&][\w.-]*(?:key|token|secret|password|passwd|sig|signature|auth|session)[\w.-]*=)[^&#\s"']+/gi, "$1****")
    .replace(/\b(Bearer|Basic|token)\s+[A-Za-z0-9._~+/=-]{8,}/gi, "$1 ****")
    .replace(SECRET_TOKEN, (t) => mask(t));

export function finding(
  rule: Rule,
  file: SourceFile,
  line: number,
  evidence: string,
  message: string,
  severity: Severity = rule.severity,
): Omit<Finding, "context"> {
  return {
    ruleId: rule.id,
    module: rule.module,
    severity,
    file: file.path,
    line,
    evidence: redactSecrets(evidence.length > 240 ? snippet(evidence, 0, 240) : evidence),
    message: redactSecrets(message),
    fixable: Boolean(rule.fix),
  };
}

/** First 1-based line containing `needle`, or 1. Prefer exact offsets (see rules/json.ts) where available. */
export const lineOf = (file: SourceFile, needle: string) => file.lines.findIndex((l) => l.includes(needle)) + 1 || 1;

// Characters that render as nothing or reorder text. Removing them before phrase matching stops "Ig\u200Dnore" tricks.
export const INVISIBLE = /[\u00AD\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

/** Text with invisible characters removed; newlines are kept, so line numbers still line up. */
export const visible = (s: string) => s.replace(INVISIBLE, "");
