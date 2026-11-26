export type Registry = "npm" | "pypi";
export type ResolveVersion = (registry: Registry, name: string) => Promise<string | null>;

const NAME: Record<Registry, RegExp> = {
  npm: /^(@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/i,
  pypi: /^[A-Za-z0-9][\w.-]*$/,
};
// Two-part versions are normal on PyPI ("2025.4", "1.0").
const VERSION = /^\d+(\.\d+)+[\w.+!-]*$/;

/** Latest published version from the public registry, or null on any failure. Only the package name is sent. */
export const latestVersion: ResolveVersion = async (registry, name) => {
  if (!NAME[registry].test(name)) return null; // names come from the scanned repo: never let them shape the URL
  const url = registry === "npm" ? `https://registry.npmjs.org/${name}/latest` : `https://pypi.org/pypi/${name}/json`;
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(10_000) });
    if (!res.ok) return null;
    const data = (await res.json()) as { version?: unknown; info?: { version?: unknown } };
    const version = registry === "npm" ? data.version : data.info?.version;
    return typeof version === "string" && VERSION.test(version) ? version : null;
  } catch {
    return null;
  }
};
