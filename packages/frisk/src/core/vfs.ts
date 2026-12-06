import { posix } from "node:path";
import { isAgentPath } from "./rules/agent/files.js";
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
 * A link is checked when its path, as a file or as a folder, is one Frisk's rules read: the sensitive paths above and
 * every agent path (audit #7: `.claude` as a folder link, `.windsurfrules`, Kiro steering, Copilot instructions…).
 */
export const isLinkChecked = (path: string) =>
  isSensitivePath(path) || isSensitivePath(`${path}/`) || isAgentPath(path) || isAgentPath(`${path}/x`);

const MAX_HOPS = 8;

/**
 * Checked links are scanned through their target, because git and AI tools follow them (Kiro B-1, audit #7). Nothing
 * is read again: targets are files already loaded from inside the repo. A link may point to a file or a folder, and
 * may go through other links (chains, linked folders), up to MAX_HOPS. Each copy keeps `linkOf`, the real file, so it
 * is scored as that file and never patched. A target outside the repo, or inside but not loaded, gives a note, so the
 * link never passes as clean. `links` may hold every link in the repo; only checked ones are copied. Returns the notes.
 */
export function addLinkedFiles(files: SourceFile[], links: Link[], limits: Limits): string[] {
  const byPath = new Map(files.map((f) => [f.path, f]));
  const linkTo = new Map(links.map((l) => [l.path, l.target]));
  const loaded = [...files];

  /** Follows links and linked folders to a loaded file or folder, or reports that the path leaves the repo. */
  function resolve(start: string): { file?: SourceFile; folder?: string; outside?: boolean } {
    let path = start;
    for (let hop = 0; hop <= MAX_HOPS; hop++) {
      if (isUnsafePath(path)) return { outside: true };
      const file = byPath.get(path);
      if (file) return { file };
      if (loaded.some((f) => f.path.startsWith(`${path}/`))) return { folder: path };
      const direct = linkTo.get(path);
      const through = direct === undefined ? [...linkTo].find(([link]) => path.startsWith(`${link}/`)) : undefined;
      if (direct !== undefined) path = direct;
      else if (through) path = posix.normalize(through[1] + path.slice(through[0].length));
      else return {};
    }
    return {};
  }

  const notes: string[] = [];
  const add = (path: string, file: SourceFile) => {
    if (files.length >= limits.maxFiles) throw new Error(`Repository has more than ${limits.maxFiles} files`);
    files.push({ ...file, path, context: classify(path), linkOf: file.linkOf ?? file.path });
  };
  for (const { path, target } of links) {
    if (!isLinkChecked(path)) continue;
    const found = resolve(target);
    if (found.file) add(path, found.file);
    else if (found.folder) {
      for (const f of loaded) if (f.path.startsWith(`${found.folder}/`)) add(path + f.path.slice(found.folder.length), f);
    } else if (found.outside) notes.push(`${path} links outside the repository (${target}), so it could not be checked.`);
    else notes.push(`${path} links to ${target} inside the repository, which was not read (skipped, too large, a loop or missing), so it could not be checked.`);
  }
  return notes;
}
