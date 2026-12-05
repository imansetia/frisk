import type { FileContext, SourceFile } from "./types.js";

export const LIMITS = {
  maxArchiveBytes: 50_000_000,
  maxTotalBytes: 200_000_000,
  maxFileBytes: 1_000_000,
  maxFiles: 20_000,
};
export type Limits = typeof LIMITS;

// Only third-party installs and git internals are dropped. dist/build/vendor are still scanned
// (downgraded), because a postinstall hook pointing at dist/setup.js is a classic hiding spot.
// Case-insensitive because Windows/macOS folders like NODE_MODULES or Dist are the same folder.
const SKIP_DIR = /(^|\/)(node_modules|\.git)\//i;
const GENERATED = /(^|\/)(dist|build|vendor|out)\/|\.min\.(js|mjs|cjs)$|\.map$/i;
// Test folders and test-file naming across ecosystems: a.test.ts, a_test.go, a_tests.rs, test_a.py, a_spec.rb.
const TEST =
  /(^|\/)(tests?|__tests__|fixtures?|examples?|samples?)\/|\.example$|(^|\/)\.env\.(example|sample)$|\.(test|spec)\.[cm]?[jt]sx?$|_tests?\.(go|rs|py|rb)$|(^|\/)test_[^/]*\.py$|_spec\.rb$|(^|\/)tests\.rs$/i;

// Files whose content decides what runs on install, in CI, or inside an AI agent. Never skipped silently.
const SENSITIVE =
  /(^|\/)(package\.json|setup\.py|setup\.cfg|pyproject\.toml|Makefile|SKILL\.md|CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.mcp\.json|mcp\.json|\.cursorrules)$|(^|\/)\.github\/workflows\/|(^|\/)\.(vscode|claude|cursor)\//i;

// Scripts and configs are always read as text: a NUL byte in a comment must not hide a file Node or Python would still run.
const TEXT =
  /\.([cm]?[jt]sx?|json[c5]?|ya?ml|toml|md|mdc|txt|sh|bash|zsh|fish|ps1|psm1|bat|cmd|py|pyw|rb|pl|php|lua|cfg|ini|env|xml|html?|vue|svelte)$|(^|\/)(Dockerfile|Makefile|\.[^/]+rc)$/i;

export const isSkippedPath = (path: string) => SKIP_DIR.test(path);
export const isSensitivePath = (path: string) => SENSITIVE.test(path);

export const isUnsafePath = (path: string) =>
  /^[\\/]/.test(path) || /^[a-zA-Z]:/.test(path) || path.split(/[\\/]/).includes("..");

// Folders whose contents an AI tool loads automatically, whatever the subfolder is called (.claude/skills/test/…).
const LIVE_AGENT_ROOT = /(^|\/)\.(claude|cursor|kiro|windsurf|clinerules|roo|github\/(prompts|instructions))\//i;

export function classify(path: string): FileContext {
  // Inside a live agent folder only the part before it counts: .claude/skills/test/SKILL.md is live,
  // fixtures/x/.claude/skills/a/SKILL.md is a fixture.
  const root = LIVE_AGENT_ROOT.exec(path);
  const where = root ? path.slice(0, root.index + root[1].length) : path;
  if (TEST.test(where)) return "test";
  if (GENERATED.test(where)) return "generated";
  return "source";
}

/** Returns null for binary content: a NUL byte in the first 8 KB, unless it is a known text/script file, has a shebang, or a UTF-16 BOM. */
export function toSourceFile(path: string, data: Buffer): SourceFile | null {
  const bom = data[0] === 0xff && data[1] === 0xfe ? "utf-16le" : data[0] === 0xfe && data[1] === 0xff ? "utf-16be" : null;
  const textual = bom || TEXT.test(path) || data.subarray(0, 2).toString() === "#!";
  if (!textual && data.subarray(0, 8000).includes(0)) return null;
  // A leading UTF-8 BOM is dropped like the UTF-16 ones (TextDecoder drops those): npm and Node ignore it, so JSON
  // behind a BOM must parse here too, or its hooks and configs would scan as clean (R-83). A BOM later in the file stays.
  const utf8Bom = !bom && data[0] === 0xef && data[1] === 0xbb && data[2] === 0xbf;
  const text = bom ? new TextDecoder(bom).decode(data) : data.subarray(utf8Bom ? 3 : 0).toString("utf8");
  return { path, text, lines: text.split(/\r?\n/), context: classify(path), ...(utf8Bom ? { utf8Bom: true as const } : {}) };
}

/** A link inside the scanned repo: its path and its target, both relative to the repo root. */
export interface Link {
  path: string;
  target: string;
}

/**
 * A sensitive file (CLAUDE.md, .mcp.json, package.json, a workflow…) that is a symlink or hard link is checked
 * through its target, because git and AI tools follow the link (Kiro B-1). Nothing is read again: the target must be
 * a file already loaded from inside the repo. Any other target is reported in a note, so the link never passes as
 * clean. Returns the notes; adds the linked copies to `files`.
 */
export function addLinkedFiles(files: SourceFile[], links: Link[], limits: Limits): string[] {
  const byPath = new Map(files.map((f) => [f.path, f]));
  const notes: string[] = [];
  for (const { path, target } of links) {
    const file = isUnsafePath(target) ? undefined : byPath.get(target);
    if (!file) {
      notes.push(`${path} links to ${target}, outside the repository or not readable, so it could not be checked.`);
      continue;
    }
    if (files.length >= limits.maxFiles) throw new Error(`Repository has more than ${limits.maxFiles} files`);
    files.push({ ...file, path, context: classify(path) });
  }
  return notes;
}
