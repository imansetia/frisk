import type { Registry } from "../types.js";

export type ResolveVersion = (registry: Registry, name: string) => Promise<string | null>;

const NAME: Record<Registry, RegExp> = {
  npm: /^(@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/i,
  pypi: /^[A-Za-z0-9][\w.-]*$/,
  github: /^[\w.-]+\/[\w.-]+@[\w][\w./-]*$/,
};
// Two-part versions are normal on PyPI ("2025.4", "1.0").
const VERSION = /^\d+(\.\d+)+[\w.+!-]*$/;
const SHA = /^[0-9a-f]{40}$/;
const TIMEOUT_MS = 10_000;

/**
 * Resolves a lookup online, or null on any failure: npm/PyPI latest version, or the commit SHA a GitHub
 * tag/branch points to (GITHUB_TOKEN raises the rate limit when set). Only the package or repo name is sent.
 */
export const resolveOnline: ResolveVersion = async (registry, name) => {
  // Names come from the scanned repo: never let them shape the URL beyond a validated name.
  if (!NAME[registry].test(name) || name.split(/[/@]/).some((s) => s === "." || s === "..")) return null;
  try {
    if (registry === "github") {
      const [repo, ref] = name.split("@");
      const headers: Record<string, string> = { accept: "application/vnd.github.sha", "user-agent": "friskr" };
      if (process.env.GITHUB_TOKEN) headers.authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
      const res = await fetch(`https://api.github.com/repos/${repo}/commits/${encodeURIComponent(ref)}`, { headers, signal: AbortSignal.timeout(TIMEOUT_MS) });
      const sha = res.ok ? (await res.text()).trim() : "";
      return SHA.test(sha) ? sha : null;
    }
    const url = registry === "npm" ? `https://registry.npmjs.org/${name}/latest` : `https://pypi.org/pypi/${name}/json`;
    const res = await fetch(url, { signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (!res.ok) return null;
    const data = (await res.json()) as { version?: unknown; info?: { version?: unknown } };
    const version = registry === "npm" ? data.version : data.info?.version;
    return typeof version === "string" && VERSION.test(version) ? version : null;
  } catch {
    return null;
  }
};
