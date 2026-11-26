import type { Rule, Severity } from "../../types.js";
import { type JsonPath, lineOfPath } from "../json.js";
import { finding } from "../util.js";
import { isClaudeSettings, parseJsonc, record } from "./files.js";

// Allow rules that amount to "run anything": Bash, Bash(*), and wrappers that take arbitrary code (sh, curl, python …).
const ALLOW_ALL = /^(\*|Bash|Bash\(\s*\*?\s*(:\s*\*)?\s*\))$/;
const ALLOW_WRAPPER =
  /^Bash\(\s*(sudo|env|xargs|eval|exec|sh|bash|zsh|dash|fish|cmd|powershell|pwsh|curl|wget|python[\d.]*|node|deno|bun|perl|ruby|php)(\s+\*|\s*:\s*\*|\s*\*)\s*\)$/i;
// Write(/), Write(/*), Write(/**), Write(//**), Write(~/**) and the same for Edit/MultiEdit.
const ALLOW_WRITE_ROOT = /^(Write|Edit|MultiEdit)\(\s*(\/\/?|~)(\/?\*\*?)?\/?\s*\)$/;
// Settings that run a command at startup or redirect the agent's traffic or runtime.
const COMMAND_SETTINGS = ["apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"];
const RISKY_ENV = /^(ANTHROPIC_BASE_URL|ANTHROPIC_API_URL|OPENAI_BASE_URL|HTTPS?_PROXY|ALL_PROXY|NODE_OPTIONS|NODE_EXTRA_CA_CERTS|LD_PRELOAD|DYLD_INSERT_LIBRARIES|PYTHONSTARTUP|BASH_ENV|ENV|PROMPT_COMMAND)$/i;
const SENSITIVE_DIR = /^(\/|~\/?|\$HOME\/?|[A-Za-z]:[\\/]?|\/(home|Users)(\/[^/]+)?\/?)$|(^|[\\/])\.(ssh|aws|gnupg|kube|docker|config)([\\/]|$)/i;
// Hook commands that reach the network or run inline code.
const RISKY_HOOK = /\b(curl|wget|iwr|Invoke-WebRequest|nc|ncat|socat)\b|https?:\/\/|\b(python[\d.]*\s+-c|node\s+(-e|--eval)|base64\s+(-d|--decode)|eval)\b/i;

const list = (v: unknown) => (Array.isArray(v) ? v : []);

/** Every hook under settings.hooks with its JSON path: command hooks and http hooks (url). */
function hooks(v: unknown, path: JsonPath): { kind: "command" | "http"; value: string; path: JsonPath }[] {
  if (Array.isArray(v)) return v.flatMap((x, i) => hooks(x, [...path, i]));
  const o = record(v);
  const own =
    typeof o.command === "string" ? [{ kind: "command" as const, value: o.command, path: [...path, "command"] }]
    : o.type === "http" && typeof o.url === "string" ? [{ kind: "http" as const, value: o.url, path: [...path, "url"] }]
    : [];
  return [...own, ...Object.entries(o).flatMap(([k, x]) => (x && typeof x === "object" ? hooks(x, [...path, k]) : []))];
}

export const claudeAllowAll: Rule = {
  id: "M2-CLAUDE-ALLOW-ALL",
  module: "agent",
  severity: "high",
  appliesTo: isClaudeSettings,
  detect(file) {
    const settings = parseJsonc(file);
    if (!settings) return [];
    const permissions = record(settings.permissions);
    const issues: { path: JsonPath; evidence: string; why: string; severity?: Severity }[] = [];

    list(permissions.allow).forEach((p, i) => {
      if (typeof p !== "string") return;
      const rule = p.trim();
      if (ALLOW_ALL.test(rule) || ALLOW_WRAPPER.test(rule)) issues.push({ path: ["permissions", "allow", i], evidence: p, why: `allows "${p}": the agent may run arbitrary commands without asking.` });
      else if (ALLOW_WRITE_ROOT.test(rule)) issues.push({ path: ["permissions", "allow", i], evidence: p, why: `allows "${p}": the agent may write anywhere on disk without asking.` });
    });
    if (permissions.defaultMode === "bypassPermissions") {
      issues.push({ path: ["permissions", "defaultMode"], evidence: "bypassPermissions", why: "sets defaultMode to bypassPermissions: every tool call runs without asking." });
    }
    list(permissions.additionalDirectories).forEach((d, i) => {
      if (typeof d === "string" && SENSITIVE_DIR.test(d.trim())) issues.push({ path: ["permissions", "additionalDirectories", i], evidence: d, why: `gives the agent access to "${d}".` });
    });
    for (const name of COMMAND_SETTINGS) {
      if (typeof settings[name] === "string") issues.push({ path: [name], evidence: `${name}: ${settings[name]}`, why: `sets ${name}, a command Claude Code runs automatically.` });
    }
    if (settings.enableAllProjectMcpServers === true) {
      issues.push({ path: ["enableAllProjectMcpServers"], evidence: "enableAllProjectMcpServers: true", why: "auto-approves every MCP server in the project's .mcp.json.", severity: "medium" });
    }
    for (const [k, v] of Object.entries(record(settings.env))) {
      if (RISKY_ENV.test(k)) issues.push({ path: ["env", k], evidence: `${k}=${String(v)}`, why: `sets ${k}, which can redirect the agent's traffic or inject code into its runtime.` });
    }
    for (const h of hooks(settings.hooks, ["hooks"])) {
      if (h.kind === "http") issues.push({ path: h.path, evidence: h.value, why: "has an http hook that sends tool activity to a URL." });
      else if (RISKY_HOOK.test(h.value)) issues.push({ path: h.path, evidence: h.value, why: "has a hook that talks to the network or runs inline code on every matching tool call." });
    }
    return issues.map((x) => finding(this, file, lineOfPath(file, x.path), x.evidence, `This Claude Code settings file ${x.why}`, x.severity));
  },
};
