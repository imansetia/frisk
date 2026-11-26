import type { Rule } from "../../types.js";
import { finding, snippet } from "../util.js";
import { RUN_REF, installHooks, isPackageJson, readPackage } from "./package-json.js";

// Downloading, decoding, evaluating or fetching-and-running code inside an install hook. A bare URL is not enough
// (echo "Docs: https://…" banners are common), and neither is `node -e` alone (core-js uses it harmlessly).
const REMOTE = new RegExp(
  [
    /\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|Invoke-Expression|iex)\b/.source,
    /\beval\b|\bbase64\s+(-d|--decode)\b|child_process/.source,
    /\b(npx\s+(-y|--yes)|pnpm\s+dlx|yarn\s+dlx|bunx)\b/.source,
    /\b(powershell|pwsh)(\.exe)?\b.*\s-(e|ec|en|enc|encodedcommand)\b/.source,
    /\bnode\s+(-e|--eval|-p|--print)\b.*\b(fetch|Function|Buffer|atob|https?|net|dgram)\b/.source,
    /\bpython3?\s+-c\b.*\b(urllib|requests|exec|eval|base64|socket)\b/.source,
  ].join("|"),
  "i",
);

// Common, well-understood hook steps that are not worth even a low finding.
const KNOWN =
  /^(husky( install)?|is-ci \|\| husky( install)?|is-ci|prisma generate|tsc( -[bp] \S+)?|node-gyp rebuild|patch-package|ngcc|electron-builder install-app-deps|lefthook install|simple-git-hooks|npx only-allow \w+)$/;
const RUN_ONLY = new RegExp(`^${RUN_REF.source}$`);

// A hook is known only if every step, after `npm run` expansion, is a known step or a plain `npm run x`.
const isKnown = (command: string) =>
  command.split(/\s*(?:&&|;)\s*/).every((step) => KNOWN.test(step.trim()) || RUN_ONLY.test(step.trim()));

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
      .filter((h) => !REMOTE.test(h.command) && !isKnown(h.command))
      .map((h) =>
        finding(this, file, lineOf(file.lines, h.name), snippet(`${h.name}: ${h.command}`),
          `The "${h.name}" script runs automatically on install; review what it does.`),
      );
  },
};
