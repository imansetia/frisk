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
const SKIP_DIR = /(^|\/)(node_modules|\.git)\//;
const GENERATED = /(^|\/)(dist|build|vendor|out)\/|\.min\.(js|mjs|cjs)$|\.map$/;
const TEST = /(^|\/)(tests?|__tests__|fixtures?|examples?|samples?)\/|\.example$|(^|\/)\.env\.(example|sample)$|\.(test|spec)\.[cm]?[jt]sx?$/;

export const isSkippedPath = (path: string) => SKIP_DIR.test(path);

export const isUnsafePath = (path: string) =>
  path.startsWith("/") || /^[a-zA-Z]:/.test(path) || path.split(/[\\/]/).includes("..");

export function classify(path: string): FileContext {
  if (TEST.test(path)) return "test";
  if (GENERATED.test(path)) return "generated";
  return "source";
}

/** Returns null for binary content (NUL byte in the first 8 KB). */
export function toSourceFile(path: string, data: Buffer): SourceFile | null {
  if (data.subarray(0, 8000).includes(0)) return null;
  const text = data.toString("utf8");
  return { path, text, lines: text.split(/\r?\n/), context: classify(path) };
}
