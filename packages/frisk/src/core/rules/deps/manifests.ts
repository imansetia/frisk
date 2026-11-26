import { posix } from "node:path";
import type { SourceFile } from "../../types.js";
import { lineOfPath } from "../json.js";
import { record, str } from "../agent/files.js";

export type Ecosystem = "npm" | "PyPI";

export interface Dependency {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  /** Version taken as the lowest one a range allows (`^1.2.0` → 1.2.0), not an exact lock. */
  approximate: boolean;
  dev: boolean;
  /** Listed in a manifest the author wrote (package.json, requirements, pyproject), not only in a lockfile. */
  direct: boolean;
  file: string;
  line: number;
}

export const isNpmManifest = (path: string) => /(^|\/)package\.json$/.test(path);
export const isNpmLock = (path: string) => /(^|\/)(package-lock|npm-shrinkwrap)\.json$/.test(path);
export const isRequirements = (path: string) => /(^|\/)requirements[\w.-]*\.(txt|in)$/i.test(path);
export const isPyproject = (path: string) => /(^|\/)pyproject\.toml$/.test(path);
export const isDependencyFile = (path: string) => isNpmManifest(path) || isNpmLock(path) || isRequirements(path) || isPyproject(path);

/** Lowest version a range allows, or null for tags, URLs, git, workspaces and anything else not resolvable. */
export function minVersion(range: string): { version: string; exact: boolean } | null {
  const first = range.trim().split("||")[0].trim().split(/\s+(?=[<>=~^])|,/)[0].trim();
  const m = /^(?:==|===|=|\^|~=?|>=|v)?\s*v?(\d+(?:\.\d+){0,2})([-+.][\w.+-]*)?$/.exec(first);
  if (!m) return null;
  const parts = m[1].split(".");
  while (parts.length < 3) parts.push("0");
  return { version: parts.join(".") + (m[2] && /^[-+]/.test(m[2]) ? m[2] : ""), exact: /^(==|===|=)?\s*v?\d/.test(first) && !/[\^~><*x]/.test(first) };
}

const npm = (file: SourceFile, name: string, range: string, dev: boolean, path: (string | number)[]): Dependency[] => {
  const v = minVersion(range);
  return v ? [{ ecosystem: "npm", name, version: v.version, approximate: !v.exact, dev, direct: true, file: file.path, line: lineOfPath(file, path) }] : [];
};

function packageJson(file: SourceFile): Dependency[] {
  let pkg: Record<string, unknown>;
  try {
    pkg = record(JSON.parse(file.text));
  } catch {
    return [];
  }
  return (["dependencies", "optionalDependencies", "peerDependencies", "devDependencies"] as const).flatMap((group) =>
    Object.entries(record(pkg[group])).flatMap(([name, range]) => npm(file, name, str(range), group === "devDependencies", [group, name])),
  );
}

function packageLock(file: SourceFile): Dependency[] {
  let lock: Record<string, unknown>;
  try {
    lock = record(JSON.parse(file.text));
  } catch {
    return [];
  }
  const lockDep = (name: string, e: Record<string, unknown>, path: (string | number)[]): Dependency[] =>
    typeof e.version === "string" && /^\d/.test(e.version) && !e.link
      ? [{ ecosystem: "npm", name, version: e.version, approximate: false, dev: Boolean(e.dev || e.devOptional), direct: false, file: file.path, line: lineOfPath(file, path) }]
      : [];
  const packages = record(lock.packages);
  if (Object.keys(packages).length) {
    // lockfileVersion 2/3: "node_modules/a/node_modules/@s/b" → "@s/b"
    return Object.entries(packages).flatMap(([key, e]) =>
      key.includes("node_modules/") ? lockDep(key.slice(key.lastIndexOf("node_modules/") + 13), record(e), ["packages", key]) : [],
    );
  }
  // lockfileVersion 1: nested "dependencies"
  const walk = (deps: unknown, path: (string | number)[]): Dependency[] =>
    Object.entries(record(deps)).flatMap(([name, e]) => [
      ...lockDep(name, record(e), [...path, name]),
      ...walk(record(e).dependencies, [...path, name, "dependencies"]),
    ]);
  return walk(lock.dependencies, ["dependencies"]);
}

/** `name[extras] (==|>=|~=) 1.2.3 ; markers` → dependency. PEP 503 name normalisation. */
function pep508(file: SourceFile, spec: string, line: number, dev: boolean): Dependency[] {
  const m = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([^;#]*)/.exec(spec);
  if (!m || /^(-|https?:|git\+|file:)/.test(spec.trim())) return [];
  const v = minVersion(m[3].trim().replace(/^\(|\)$/g, ""));
  const name = m[1].toLowerCase().replace(/[-_.]+/g, "-");
  return v ? [{ ecosystem: "PyPI", name, version: v.version, approximate: !v.exact, dev, direct: true, file: file.path, line }] : [];
}

function requirements(file: SourceFile): Dependency[] {
  const dev = /dev|test|lint|doc/i.test(posix.basename(file.path));
  return file.lines.flatMap((l, i) => (l.trim() && !l.trim().startsWith("#") ? pep508(file, l, i + 1, dev) : []));
}

// shortcut: a line-based TOML reader for the two common layouts (PEP 621 lists, Poetry tables); a TOML parser
// dependency would be exact, upgrade if real pyproject files slip through.
function pyproject(file: SourceFile): Dependency[] {
  const out: Dependency[] = [];
  let section = "";
  let inList = false;
  let listDev = false;
  file.lines.forEach((raw, i) => {
    const l = raw.replace(/\s+#.*$/, "");
    const header = /^\s*\[([^\]]+)\]\s*$/.exec(l);
    if (header) {
      section = header[1].trim();
      inList = false;
      return;
    }
    if (/^(project|project\.optional-dependencies|dependency-groups)$/.test(section) && /^\s*[\w-]+\s*=\s*\[/.test(l)) {
      const key = /^\s*([\w-]+)/.exec(l)![1];
      inList = section !== "project" || key === "dependencies";
      listDev = section !== "project" && /dev|test|lint|doc/i.test(key);
    }
    if (inList) {
      for (const m of l.matchAll(/"([^"]+)"|'([^']+)'/g)) out.push(...pep508(file, m[1] ?? m[2], i + 1, listDev));
      if (l.includes("]")) inList = false;
      return;
    }
    const poetry = /^tool\.poetry\.(dev-)?dependencies$|^tool\.poetry\.group\.([\w-]+)\.dependencies$/.exec(section);
    const entry = poetry && /^\s*([A-Za-z0-9][\w.-]*)\s*=\s*(?:"([^"]*)"|\{[^}]*version\s*=\s*"([^"]*)")/.exec(l);
    if (entry && entry[1].toLowerCase() !== "python") {
      const dev = Boolean(poetry![1] || (poetry![2] && /dev|test|lint|doc/i.test(poetry![2])));
      // Poetry: "^1.2" and "~1.2" allow newer versions, a bare "1.2.3" means exactly that version.
      const spec = (entry[2] ?? entry[3] ?? "").trim().replace(/^\^/, ">=").replace(/^~(?!=)/, ">=").replace(/^(?=\d)/, "==");
      out.push(...pep508(file, `${entry[1]}${spec}`, i + 1, dev));
    }
  });
  return out;
}

/** Dependencies declared in one file. */
export function parseManifest(file: SourceFile): Dependency[] {
  if (isNpmLock(file.path)) return packageLock(file);
  if (isNpmManifest(file.path)) return packageJson(file);
  if (isRequirements(file.path)) return requirements(file);
  if (isPyproject(file.path)) return pyproject(file);
  return [];
}

/**
 * Every dependency in the repo, preferring exact lockfile versions: a package.json next to a package-lock.json
 * is skipped for version lookup (the lock already has what is installed).
 */
export function dependencies(files: SourceFile[]): Dependency[] {
  const locked = new Set(files.filter((f) => isNpmLock(f.path)).map((f) => posix.dirname(f.path)));
  return files.flatMap((f) => (isNpmManifest(f.path) && locked.has(posix.dirname(f.path)) ? [] : parseManifest(f)));
}
