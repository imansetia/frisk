import { posix } from "node:path";
import type { Edit, Rule, SourceFile } from "../../types.js";
import { lineOfPath, replaceAt } from "../json.js";
import { SECRET_TOKEN, finding, mask } from "../util.js";
import { type McpServer, isMcpConfig, mcpServers } from "./files.js";

const isVsCode = (file: SourceFile) => /(^|\/)\.vscode\//.test(file.path);
/** Program name without directory or Windows extension: "/usr/local/bin/npx" and "C:\x\npx.cmd" are both "npx". */
const base = (word: string) => (word.split(/[\\/]/).pop() ?? "").replace(/\.(cmd|exe|bat|ps1)$/i, "").toLowerCase();
const words = (s: McpServer) => [s.command, ...s.args]; // words[i + 1] is args[i]
const edits = (list: (Edit | null)[]) => list.filter((e): e is Edit => e !== null);

// ---------- filesystem server rooted at / or a home folder ----------

const ROOT =
  /^(\/|[a-z]:\/?|~\/?|\$HOME\/?|\$\{HOME\}\/?|\$\{env:(HOME|USERPROFILE)\}\/?|%USERPROFILE%\/?|\/(home|Users)(\/[^/]+)?\/?|[a-z]:\/Users(\/[^/]+)?\/?)$/i;
const isFilesystemServer = (s: McpServer) => /filesystem/i.test(`${s.name} ${s.command} ${s.args.join(" ")}`);

/** Root-like arguments, also as `--dir=/`, with backslashes and `..` normalized (`/..` is `/`). */
const rootArgs = (s: McpServer) =>
  isFilesystemServer(s)
    ? s.args.flatMap((arg, index) => {
        const [, prefix = "", value] = /^(--?[\w-]+=)?([\s\S]*)$/.exec(arg)!;
        const slashed = value.replace(/\\/g, "/");
        return ROOT.test(slashed) || ROOT.test(posix.normalize(slashed)) ? [{ index, prefix, value }] : [];
      })
    : [];

export const mcpFsRoot: Rule = {
  id: "M2-MCP-FS-ROOT",
  module: "agent",
  severity: "high",
  appliesTo: isMcpConfig,
  detect(file) {
    return mcpServers(file).flatMap((s) =>
      rootArgs(s).map((r) =>
        finding(this, file, lineOfPath(file, [...s.argsPath, r.index]), `${s.name}: ${r.prefix}${r.value}`,
          `MCP filesystem server "${s.name}" can read and write the whole disk or home folder, including SSH keys and credentials.`),
      ),
    );
  },
  fix(file) {
    const folder = isVsCode(file) ? "${workspaceFolder}" : ".";
    return edits(mcpServers(file).flatMap((s) => rootArgs(s).map((r) => replaceAt(file, [...s.argsPath, r.index], r.prefix + folder))));
  },
};

// ---------- npx/uvx-style packages without an exact version ----------

type Registry = "npm" | "pypi";
const RUNNERS: [string[], Registry][] = [
  [["npx"], "npm"], [["pnpx"], "npm"], [["bunx"], "npm"], [["pnpm", "dlx"], "npm"], [["yarn", "dlx"], "npm"], [["npm", "exec"], "npm"],
  [["uvx"], "pypi"], [["pipx", "run"], "pypi"], [["uv", "tool", "run"], "pypi"],
];
const VALUE_FLAGS = /^(--from|--with|--python|--index-url|--extra-index-url|-c|--call|--registry)$/;

/** The package a server launches through a runner, and the index of that spec in `args`. */
function launchedPackage(s: McpServer): { registry: Registry; spec: string; index: number } | null {
  const w = words(s);
  for (let i = 0; i < w.length; i++) {
    const runner = RUNNERS.find(([names]) => names.every((n, k) => base(w[i + k] ?? "") === n));
    if (!runner) continue;
    for (let j = i + runner[0].length; j < w.length; j++) {
      const word = w[j];
      if (word.startsWith("--package=")) return { registry: runner[1], spec: word.slice(10), index: j - 1 };
      if (word === "-p" || word === "--package") return w[j + 1] ? { registry: runner[1], spec: w[j + 1], index: j } : null;
      if (VALUE_FLAGS.test(word)) j++;
      else if (!word.startsWith("-")) return { registry: runner[1], spec: word, index: j - 1 };
    }
    return null;
  }
  return null;
}

const EXACT_SEMVER = /^\d+\.\d+\.\d+(-[\w.]+)?(\+[\w.]+)?$/;

/** Package name when the spec carries no exact version (`pkg`, `@s/pkg`, `pkg@latest`, `pkg@^1`, `pkg>=1`, `pkg==1.*`). */
export function unpinnedName(registry: Registry, spec: string): string | null {
  if (/^[./~]|:/.test(spec)) return null; // local paths, URLs, git+ and github: specs are not registry packages
  if (registry === "npm") {
    const m = /^(@[^@/\s]+\/[^@\s]+|[^@\s]+)(?:@(.*))?$/.exec(spec);
    return m && !(m[2] !== undefined && EXACT_SEMVER.test(m[2])) ? m[1] : null;
  }
  const m = /^([A-Za-z0-9][\w.-]*)(\[[^\]]*\])?(.*)$/.exec(spec);
  if (!m || (m[3] && !/^\s*[=<>!~]/.test(m[3]))) return null;
  return /^==\d[\w.+!-]*$/.test(m[3]) && !m[3].includes("*") ? null : m[1];
}

export const unpinnedPackages = (file: SourceFile) =>
  mcpServers(file).flatMap((s) => {
    const pkg = launchedPackage(s);
    const name = pkg && unpinnedName(pkg.registry, pkg.spec);
    const extras = (pkg && /\[[^\]]*\]/.exec(pkg.spec)?.[0]) ?? "";
    return pkg && name ? [{ server: s, registry: pkg.registry, spec: pkg.spec, name, extras, path: [...s.argsPath, pkg.index] }] : [];
  });

export const mcpUnpinned: Rule = {
  id: "M2-MCP-UNPINNED",
  module: "agent",
  severity: "medium",
  appliesTo: isMcpConfig,
  detect(file) {
    return unpinnedPackages(file).map((p) =>
      finding(this, file, lineOfPath(file, p.path), `${p.server.name}: ${p.spec}`,
        `MCP server "${p.server.name}" runs whatever version of ${p.name} is newest at launch; a hijacked release runs with your permissions.`),
    );
  },
  lookups: (file) => unpinnedPackages(file).map((p) => ({ registry: p.registry, name: p.name })),
  fix(file, ctx) {
    return edits(
      unpinnedPackages(file).map((p) => {
        const version = ctx.versions.get(`${p.registry}:${p.name}`);
        if (!version) return null;
        return replaceAt(file, p.path, p.registry === "npm" ? `${p.name}@${version}` : `${p.name}${p.extras}==${version}`);
      }),
    );
  },
};

// ---------- servers that are an unrestricted shell or inline code ----------

const SHELLS = /^(bash|sh|zsh|dash|ksh|fish|cmd|powershell|pwsh)$/;
const LAUNCHERS = /^(npx|pnpx|bunx|uvx|node|deno|bun|python[\d.]*|docker|uv|pnpm|yarn|npm)$/;
const SHELL_PACKAGE = /(^|[/@-])(shell|terminal|bash|cmd|commands|exec|desktop-commander)([-_@]|$)/i;

/** The launch words when a server runs a shell command line or inline code, otherwise null. */
function inlineLaunch(s: McpServer): string | null {
  const w = words(s);
  for (let i = 0; i < w.length; i++) {
    const program = base(w[i]);
    const flag = w[i + 1] ?? "";
    if (SHELLS.test(program) && /^(-\w*c|\/[ck]|-command)$/i.test(flag)) {
      // `cmd /c npx -y pkg` is the documented way to start a server on Windows: fine when it only starts a launcher.
      const rest = w.slice(i + 2).join(" ").trim();
      if (program === "cmd" && LAUNCHERS.test(base(rest.split(/\s+/)[0])) && !/[&|;<>^`]/.test(rest)) return null;
      return w.slice(i).join(" ");
    }
    if ((/^(node|deno|bun)$/.test(program) && /^(-e|--eval|-p|--print)$/.test(flag)) || (/^python[\d.]*$/.test(program) && flag === "-c")) {
      return w.slice(i).join(" ");
    }
  }
  return null;
}

export const mcpShell: Rule = {
  id: "M2-MCP-SHELL",
  module: "agent",
  severity: "high",
  appliesTo: isMcpConfig,
  detect(file) {
    return mcpServers(file).flatMap((s) => {
      const inline = inlineLaunch(s);
      const pkg = launchedPackage(s);
      if (!inline && !(pkg && SHELL_PACKAGE.test(pkg.spec)) && !SHELL_PACKAGE.test(s.name)) return [];
      return [finding(this, file, lineOfPath(file, s.path), `${s.name}: ${inline ?? words(s).join(" ")}`,
        inline ? `MCP server "${s.name}" runs a shell command line or inline code instead of a package.` : `MCP server "${s.name}" gives the agent an unrestricted shell.`)];
    });
  },
};

// ---------- plain-http remote servers ----------

const PLAIN_HTTP = /^http:\/\/(?!(localhost|127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0)(:\d+)?(\/|$))/i;

export const mcpRemoteHttp: Rule = {
  id: "M2-MCP-REMOTE-HTTP",
  module: "agent",
  severity: "medium",
  appliesTo: isMcpConfig,
  detect(file) {
    return mcpServers(file).flatMap((s) =>
      [{ u: s.url, path: s.urlPath }, ...s.args.map((u, i) => ({ u, path: [...s.argsPath, i] }))]
        .filter(({ u }) => PLAIN_HTTP.test(u))
        .map(({ u, path }) =>
          finding(this, file, lineOfPath(file, path), `${s.name}: ${u}`,
            `MCP server "${s.name}" is reached over unencrypted http; anyone on the network can read or change its traffic.`),
        ),
    );
  },
};

// ---------- secrets written into env, headers, args or URLs ----------

// Whole-word key parts, so PATH, PYTHONPATH and AUTH_MODE are not secrets but GITHUB_PAT and API_KEY are.
const SECRET_KEY = /(^|[_-])(api[_-]?key|key|token|secret|password|passwd|pwd|pat|auth|credentials?|cookie|session)([_-]|$)|apikey|authorization|access[_-]?token/i;
const NOT_SECRET_KEY = /(^|[_-])(path|dir|url|uri|endpoint|host|mode|type|file|name|id|user(name)?|region|version|level|scopes?|method|provider|enabled?|header)$/i;
const SECRET_FLAG = /^--?[\w-]*(token|key|secret|password|passwd|auth)[\w-]*$/i;
const PLACEHOLDER = /^\$\{|^\$[A-Z_]|^%[A-Z_]+%$|<[^>]*>|your|xxx|placeholder|changeme|example|replace|dummy|redacted|\*{3,}|^\.+$|^(true|false|null)$/i;
const PATH_OR_URL = /^(\/|\.{1,2}[\\/]|[A-Za-z]:[\\/]|~|https?:\/\/)/;

const plausible = (v: string) => v.length >= 8 && !PLACEHOLDER.test(v) && !/^(.)\1+$/.test(v);
const knownToken = (v: string) => v.match(SECRET_TOKEN)?.[0] ?? null;

interface InlineSecret {
  server: string;
  key: string;
  value: string; // the whole JSON string value
  secret: string; // the part to hide
  path: (string | number)[];
}

function inlineSecrets(file: SourceFile): InlineSecret[] {
  return mcpServers(file).flatMap((s) => {
    const found: InlineSecret[] = [];
    for (const f of s.env) {
      const secret = f.value.replace(/^(Bearer|Basic|token)\s+/i, "");
      if (plausible(secret) && (knownToken(secret) || (SECRET_KEY.test(f.key) && !NOT_SECRET_KEY.test(f.key) && !PATH_OR_URL.test(secret)))) {
        found.push({ server: s.name, key: f.key, value: f.value, secret, path: f.path });
      }
    }
    s.args.forEach((arg, i) => {
      const path = [...s.argsPath, i];
      const inlineFlag = /^(--?[\w-]+)=(.+)$/.exec(arg);
      const afterFlag = i > 0 && SECRET_FLAG.test(s.args[i - 1]) ? s.args[i - 1] : null;
      const token = knownToken(arg);
      if (token) found.push({ server: s.name, key: afterFlag ?? "arg", value: arg, secret: token, path });
      else if (inlineFlag && SECRET_FLAG.test(inlineFlag[1]) && plausible(inlineFlag[2]) && !PATH_OR_URL.test(inlineFlag[2])) {
        found.push({ server: s.name, key: inlineFlag[1], value: arg, secret: inlineFlag[2], path });
      } else if (afterFlag && plausible(arg) && !PATH_OR_URL.test(arg)) found.push({ server: s.name, key: afterFlag, value: arg, secret: arg, path });
    });
    const url = /\/\/[^/\s:@]+:([^@\s/]+)@/.exec(s.url)?.[1] ?? /[?&][\w.-]*(?:key|token|secret|password|sig)[\w.-]*=([^&#\s]+)/i.exec(s.url)?.[1];
    if (url && plausible(url)) found.push({ server: s.name, key: "url", value: s.url, secret: url, path: s.urlPath });
    return found;
  });
}

const envName = (key: string) => key.replace(/^-+/, "").toUpperCase().replace(/[^A-Z0-9]+/g, "_") || "MCP_SECRET";

export const inlineSecret: Rule = {
  id: "M2-INLINE-SECRET",
  module: "agent",
  severity: "high",
  appliesTo: isMcpConfig,
  detect(file) {
    return inlineSecrets(file).map((s) =>
      finding(this, file, lineOfPath(file, s.path), `${s.server}.${s.key} = ${mask(s.secret)}`,
        `Secret written directly into the config of MCP server "${s.server}"; move it to an environment variable and rotate it.`),
    );
  },
  fix(file) {
    return edits(
      inlineSecrets(file).map((s) => {
        const name = envName(s.key === "arg" || s.key === "url" ? `${s.server}_${s.key === "url" ? "url_secret" : "token"}` : s.key);
        return replaceAt(file, s.path, s.value.replace(s.secret, isVsCode(file) ? `\${env:${name}}` : `\${${name}}`));
      }),
    );
  },
};
