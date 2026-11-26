import type { Finding, Rule, Severity, SourceFile } from "../types.js";

/** Script and source files rules read as code (not docs or data). */
export const CODE_FILE = /\.([cm]?[jt]sx?|py|pyw|sh|bash|zsh|ps1|psm1|bat|cmd|rb|pl|php)$/i;

const SLASH_COMMENT = /^\s*(\/\/|\*(?!\/)(\s|$)|\/\*.*\*\/\s*$)/;
const HASH_COMMENT = /^\s*(#|REM\s|::)/i;

/**
 * True for a whole-line comment. `#` only counts outside JS/TS, where `#x = …` is a private field;
 * a line like `*\/ eval(x)` is code, not a comment.
 */
export function isComment(path: string, line: string): boolean {
  return SLASH_COMMENT.test(line) || (!/\.([cm]?[jt]sx?|jsonc?)$/i.test(path) && HASH_COMMENT.test(line));
}

/** Up to `width` characters of `line` around `index`, so a 1 MB minified line yields a readable snippet. */
export function snippet(line: string, index = 0, width = 160): string {
  const start = Math.max(0, index - 40);
  const cut = line.slice(start, start + width).trim();
  return (start > 0 ? "…" : "") + cut + (start + width < line.length ? "…" : "");
}

export function finding(
  rule: Rule,
  file: SourceFile,
  line: number,
  evidence: string,
  message: string,
  severity: Severity = rule.severity,
): Omit<Finding, "context"> {
  return { ruleId: rule.id, module: rule.module, severity, file: file.path, line, evidence, message, fixable: false };
}

/** Every line matching `re`, as findings. */
export function matchLines(rule: Rule, file: SourceFile, re: RegExp, message: string): Omit<Finding, "context">[] {
  return file.lines.flatMap((text, i) => {
    const m = isComment(file.path, text) ? null : re.exec(text);
    return m ? [finding(rule, file, i + 1, snippet(text, m.index), message)] : [];
  });
}
