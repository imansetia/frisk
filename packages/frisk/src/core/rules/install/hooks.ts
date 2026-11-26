import type { Rule } from "../../types.js";
import { finding, snippet } from "../util.js";
import { installHooks, isPackageJson, readPackage } from "./package-json.js";

// Download, decode or eval inside an install hook. `node -e` alone is not enough: core-js and others use it harmlessly.
const REMOTE =
  /\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|Invoke-Expression|iex)\b|\beval\b|https?:\/\/|\bbase64\s+(-d|--decode)\b|\s-(enc|EncodedCommand)\s|child_process/i;

// Common, well-understood hooks that are not worth even a low finding.
const KNOWN =
  /^(husky( install)?|is-ci \|\| husky( install)?|prisma generate|tsc( -[bp] \S+)?|node-gyp rebuild|patch-package|ngcc|electron-builder install-app-deps|npm run build|pnpm (run )?build|yarn build|lefthook install|simple-git-hooks|npx only-allow \w+)$/;

const lineOf = (lines: string[], name: string) => lines.findIndex((l) => l.includes(`"${name}"`)) + 1 || 1;

export const hookRemoteExec: Rule = {
  id: "M1-HOOK-REMOTE-EXEC",
  module: "install",
  severity: "critical",
  appliesTo: isPackageJson,
  detect(file) {
    const pkg = readPackage(file);
    if (!pkg) return [];
    return installHooks(pkg)
      .filter((h) => REMOTE.test(h.command))
      .map((h) =>
        finding(this, file, lineOf(file.lines, h.name), snippet(`${h.name}: ${h.command}`),
          `The "${h.name}" script downloads, decodes or evaluates code when this package is installed.`),
      );
  },
};

export const hookPresent: Rule = {
  id: "M1-HOOK-PRESENT",
  module: "install",
  severity: "low",
  appliesTo: isPackageJson,
  detect(file) {
    const pkg = readPackage(file);
    if (!pkg) return [];
    return installHooks(pkg)
      .filter((h) => !REMOTE.test(h.command) && !KNOWN.test(h.command.trim()))
      .map((h) =>
        finding(this, file, lineOf(file.lines, h.name), snippet(`${h.name}: ${h.command}`),
          `The "${h.name}" script runs automatically on install; review what it does.`),
      );
  },
};
