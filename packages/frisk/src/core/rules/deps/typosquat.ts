import type { Rule } from "../../types.js";
import { finding } from "../util.js";
import { isNpmManifest, isPyproject, isRequirements, parseManifest } from "./manifests.js";
import { POPULAR_NPM, POPULAR_PYPI } from "./popular.js";

/** True when `a` and `b` differ by one insert, delete, substitution or swap of neighbours (Damerau distance 1). */
export function oneEditApart(a: string, b: string): boolean {
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  if (a.length === b.length) {
    if (a.slice(i + 1) === b.slice(i + 1)) return true; // substitution
    return a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2); // swap
  }
  const [long, short] = a.length > b.length ? [a, b] : [b, a];
  return long.slice(i + 1) === short.slice(i); // insert/delete
}

// Short names collide by chance (ws/os, pg/pq), so both names must have at least this many characters.
const MIN_LENGTH = 5;

export const typosquat: Rule = {
  id: "M4-TYPOSQUAT",
  module: "deps",
  severity: "medium",
  appliesTo: (file) => isNpmManifest(file.path) || isRequirements(file.path) || isPyproject(file.path),
  detect(file) {
    const seen = new Set<string>();
    return parseManifest(file).flatMap((dep) => {
      const popular = dep.ecosystem === "npm" ? POPULAR_NPM : POPULAR_PYPI;
      const name = dep.name.toLowerCase();
      if (seen.has(name) || name.startsWith("@") || name.length < MIN_LENGTH || popular.has(name)) return [];
      seen.add(name);
      const target = [...popular].find((p) => p.length >= MIN_LENGTH && oneEditApart(name, p));
      return target
        ? [finding(this, file, dep.line, `${dep.name} ≈ ${target}`, `"${dep.name}" is one typo away from the popular package "${target}"; check it is the package you meant.`)]
        : [];
    });
  },
};
