import { posix } from "node:path";
import type { SourceFile } from "../../types.js";

/** npm lifecycle scripts that run on the consumer's machine during install (prepare also runs for git installs). */
export const INSTALL_HOOKS = ["preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare"];

interface Package {
  scripts?: Record<string, unknown>;
  main?: unknown;
  module?: unknown;
  bin?: unknown;
  exports?: unknown;
}

export const isPackageJson = (file: SourceFile) => /(^|\/)package\.json$/.test(file.path);

/** Parses package.json as data (JSON.parse never runs code); null if it is not an object. */
export function readPackage(file: SourceFile): Package | null {
  try {
    const pkg: unknown = JSON.parse(file.text);
    return pkg && typeof pkg === "object" && !Array.isArray(pkg) ? (pkg as Package) : null;
  } catch {
    return null;
  }
}

/** `npm run x`, `npm run-script x`, `pnpm [run] x`, `yarn [run] x`, `bun run x`. */
export const RUN_REF = /\b(?:npm\s+run(?:-script)?|pnpm(?:\s+run)?|yarn(?:\s+run)?|bun\s+run)\s+([\w:.-]+)/g;

/** The command plus every script it reaches through `npm run`-style references, joined with `&&`. */
function expand(pkg: Package, command: string, seen: Set<string>): string {
  const parts = [command];
  for (const [, name] of command.matchAll(RUN_REF)) {
    const target = pkg.scripts?.[name];
    if (typeof target === "string" && !seen.has(name)) {
      seen.add(name);
      parts.push(expand(pkg, target, seen));
    }
  }
  return parts.join(" && ");
}

/** Install hooks with `npm run` indirection resolved, so `postinstall: npm run build` shows what build does. */
export function installHooks(pkg: Package): { name: string; command: string }[] {
  return INSTALL_HOOKS.flatMap((name) => {
    const command = pkg.scripts?.[name];
    return typeof command === "string" ? [{ name, command: expand(pkg, command, new Set([name])) }] : [];
  });
}

const FILE_REF = /[\w./@-]+\.(?:[cm]?[jt]s|sh|py|ps1)\b/g;
// The script argument of an interpreter, extension optional: `node dist/setup`, `python -u x.py`, `sh ./a`.
const RUN_TARGET =
  /\b(?:node|tsx|ts-node|bun|deno\s+run|python3?|sh|bash|zsh|pwsh|powershell(?:\.exe)?)\s+(?:-[\w-]+\s+)*["']?([\w./@-]+)/gi;

const strings = (value: unknown): string[] =>
  typeof value === "string" ? [value] : value && typeof value === "object" ? Object.values(value).flatMap(strings) : [];

/**
 * Files that run when the package is installed or used: install-hook targets, and (unless `installOnly`)
 * main, module, bin and exports. These keep full severity even under dist/ or test/, otherwise a payload
 * hides behind the downgrade.
 */
export function entryPoints(files: SourceFile[], installOnly = false): Set<string> {
  const out = new Set<string>();
  for (const file of files) {
    // A fixture's package.json (test/fixtures/…) describes a sample, not this repo: it promotes nothing.
    if (!isPackageJson(file) || file.context === "test") continue;
    const pkg = readPackage(file);
    if (!pkg) continue;
    const hookRefs = installHooks(pkg).flatMap((h) => [
      ...(h.command.match(FILE_REF) ?? []),
      ...[...h.command.matchAll(RUN_TARGET)].map((m) => m[1]),
    ]);
    const refs = installOnly ? hookRefs : [...hookRefs, ...strings([pkg.main, pkg.module, pkg.bin, pkg.exports])];
    const dir = posix.dirname(file.path);
    for (const ref of refs) {
      const path = posix.normalize(posix.join(dir, ref)).replace(/\/$/, "");
      for (const ext of ["", ".js", ".mjs", ".cjs", ".ts", "/index.js"]) out.add(path + ext);
    }
  }
  return out;
}
