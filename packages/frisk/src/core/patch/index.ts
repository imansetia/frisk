import { createTwoFilesPatch } from "diff";
import type { Edit, Finding, FixContext, Lookup, Patch, Rule, SourceFile } from "../types.js";
import type { ResolveVersion } from "./registry.js";

/** True when the repo itself is hostile: fixing its config would only make it look safe to install. */
export const doNotInstall = (findings: Finding[]) => findings.some((f) => f.module === "install" && f.severity === "critical");

// A repo can list any number of packages; registry lookups are capped and run in parallel, so --patch stays bounded
// (at most one timeout, about 10 s, however many packages there are).
const MAX_LOOKUPS = 25;

async function resolveAll(wantedList: Lookup[], resolve: ResolveVersion): Promise<Map<string, string>> {
  const wanted = new Map<string, Lookup>();
  for (const p of wantedList) wanted.set(`${p.registry}:${p.name}`, p);
  const picked = [...wanted].slice(0, MAX_LOOKUPS);
  const versions = await Promise.all(picked.map(([, p]) => resolve(p.registry, p.name)));
  return new Map(picked.flatMap(([key], i) => (versions[i] ? [[key, versions[i]] as [string, string]] : [])));
}

/** Applies non-overlapping edits (earliest wins on overlap) and reports which rules contributed. */
function apply(text: string, edits: (Edit & { ruleId: string })[]): { text: string; ruleIds: string[] } {
  const kept: (Edit & { ruleId: string })[] = [];
  for (const e of [...edits].sort((a, b) => a.start - b.start || a.end - b.end)) {
    if (kept.length && e.start < kept[kept.length - 1].end) continue;
    kept.push(e);
  }
  let out = text;
  for (const e of [...kept].reverse()) out = out.slice(0, e.start) + e.text + out.slice(e.end);
  const ruleIds = [...new Set(kept.filter((e) => text.slice(e.start, e.end) !== e.text).map((e) => e.ruleId))];
  return { text: out, ruleIds };
}

/**
 * Unified diffs for every fixable finding. Every fix is an edit at exact offsets in the original file, so one
 * fix can never touch an unrelated key or server. Nothing is written to disk. Fixes that need online facts
 * (package versions, action commit SHAs) declare `lookups`; without `resolve` those fixes are left out.
 */
export async function buildPatches(files: SourceFile[], findings: Finding[], rules: Rule[], resolve?: ResolveVersion): Promise<Patch[]> {
  if (doNotInstall(findings)) return [];
  const byFile = new Map<string, Set<string>>();
  for (const f of findings) if (f.fixable) byFile.set(f.file, (byFile.get(f.file) ?? new Set()).add(f.ruleId));
  // A link is stored as a link by git: a diff of the target's text would not apply to it, so only real files get one.
  const targets = files.filter((f) => byFile.has(f.path) && !f.linkOf);

  const lookups = resolve
    ? targets.flatMap((f) => rules.filter((r) => r.lookups && byFile.get(f.path)!.has(r.id)).flatMap((r) => r.lookups!(f)))
    : [];
  const ctx: FixContext = { versions: resolve && lookups.length ? await resolveAll(lookups, resolve) : new Map() };

  const patches: Patch[] = [];
  for (const file of targets) {
    const ruleIds = byFile.get(file.path)!;
    const edits = rules.filter((r) => r.fix && ruleIds.has(r.id)).flatMap((r) => r.fix!(file, ctx).map((e) => ({ ...e, ruleId: r.id })));
    const result = apply(file.text, edits);
    if (result.ruleIds.length) {
      // Both sides get the BOM back, so a hunk that touches line 1 still matches the file on disk.
      const bom = file.utf8Bom ? "\uFEFF" : "";
      patches.push({ file: file.path, ruleIds: result.ruleIds, diff: createTwoFilesPatch(`a/${file.path}`, `b/${file.path}`, bom + file.text, bom + result.text) });
    }
  }
  return patches;
}
