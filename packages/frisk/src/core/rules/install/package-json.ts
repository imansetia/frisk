import { posix } from "node:path";
import type { SourceFile } from "../../types.js";

/** npm lifecycle scripts that run on the consumer's machine during install (prepare also runs for git installs). */
export const INSTALL_HOOKS = ["preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare"];

interface Package {
  scripts?: Record<string, unknown>;
  main?: unknown;
  bin?: unknown;
}

export const isPackageJson = (path: string) => /(^|\/)package\.json$/.test(path);

/** Parses package.json as data (JSON.parse never runs code); null if it is not an object. */
export function readPackage(file: SourceFile): Package | null {
  try {
    const pkg: unknown = JSON.parse(file.text);
    return pkg && typeof pkg === "object" && !Array.isArray(pkg) ? (pkg as Package) : null;
  } catch {
    return null;
  }
}

export function installHooks(pkg: Package): { name: string; command: string }[] {
  return INSTALL_HOOKS.flatMap((name) => {
    const command = pkg.scripts?.[name];
    return typeof command === "string" ? [{ name, command }] : [];
  });
}

const FILE_REF = /[\w./@-]+\.(?:[cm]?[jt]s|sh|py|ps1)\b/g;

/**
 * Files that run when the package is installed or used: main, bin, and files named in install hooks.
 * These keep full severity even under dist/ or test/, otherwise a payload hides behind the downgrade.
 */
export function entryPoints(files: SourceFile[]): Set<string> {
  const out = new Set<string>();
  for (const file of files) {
    if (!isPackageJson(file.path)) continue;
    const pkg = readPackage(file);
    if (!pkg) continue;
    const bins = typeof pkg.bin === "string" ? [pkg.bin] : Object.values(pkg.bin ?? {});
    const hookRefs = installHooks(pkg).flatMap((h) => h.command.match(FILE_REF) ?? []);
    const dir = posix.dirname(file.path);
    for (const ref of [pkg.main, ...bins, ...hookRefs]) {
      if (typeof ref !== "string") continue;
      const path = posix.normalize(posix.join(dir, ref)).replace(/\/$/, "");
      for (const candidate of [path, `${path}.js`, `${path}/index.js`]) out.add(candidate);
    }
  }
  return out;
}
