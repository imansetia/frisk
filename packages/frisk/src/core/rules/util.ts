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
  const shebang = file.lines[0]?.startsWith("#!") ? file.lines[0] : "";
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
// shortcut: regex literals are told apart from division by the preceding token only; a real lexer would be exact.
const SYNTAX: Record<Exclude<Lang, "text">, RegExp> = {
  slash:
    /(\/\*[\s\S]*?\*\/|\/\/[^\n]*)|"(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[\s\S]|[^'\\\n])*'|`(?:\\[\s\S]|[^`\\])*`|(?<=(?:^|[(,=:[!&|?{};]|\breturn)\s*)\/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n[])+\/[dgimsuyv]*/gm,
  python: /(#[^\n]*)|"""[\s\S]*?"""|'''[\s\S]*?'''|"(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[\s\S]|[^'\\\n])*'/g,
  hash: /((?<=^|[\s;&|()])#[^\n]*)|"(?:\\[\s\S]|[^"\\])*"|'[^'\n]*'/gm,
  powershell: /(<#[\s\S]*?#>|(?<=^|[\s;|(])#[^\n]*)|"(?:`[\s\S]|[^"`])*"|'[^'\n]*'/gm,
  batch: /(^[ \t]*(?:@?rem\b|::)[^\n]*)/gim,
};

const codeCache = new WeakMap<SourceFile, string[]>();

/**
 * The file's lines with comments blanked to spaces. Line count and column positions match `file.lines`,
 * so rules match on code but quote evidence from the original line.
 */
export function codeLines(file: SourceFile): string[] {
  let lines = codeCache.get(file);
  if (!lines) {
    const l = lang(file);
    const text = l === "text" ? file.text : file.text.replace(SYNTAX[l], (m, comment?: string) => (comment ? m.replace(/[^\n]/g, " ") : m));
    lines = text.split("\n").map((s) => s.replace(/\r$/, ""));
    codeCache.set(file, lines);
  }
  return lines;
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
