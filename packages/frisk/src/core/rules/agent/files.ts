import type { SourceFile } from "../../types.js";
import type { JsonPath } from "../json.js";
import { codeLines } from "../util.js";

/** Instructions an AI coding agent reads and follows. */
const INSTRUCTION =
  /(^|\/)(SKILL\.md|CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions\.md)$|(^|\/)\.(kiro|claude\/(commands|agents|skills)|cursor\/rules|windsurf\/rules|clinerules|github\/(prompts|instructions))\//i;
/**
 * MCP server configs: .mcp.json, mcp.json (.cursor/, .vscode/, .roo/), claude_desktop_config.json, Windsurf's
 * mcp_config.json, Cline's cline_mcp_settings.json, .claude.json, and editor settings that embed servers
 * (.vscode/settings.json `mcp.servers`, .zed/settings.json `context_servers`).
 */
const MCP_CONFIG =
  /(^|\/)(\.?mcp\.json|claude_desktop_config\.json|mcp_config\.json|cline_mcp_settings\.json|\.claude\.json)$|(^|\/)\.(vscode|zed)\/settings\.json$/i;
const CLAUDE_SETTINGS = /(^|\/)\.claude\/settings[^/]*\.json$/i;

export const isInstructionFile = (file: SourceFile) => INSTRUCTION.test(file.path) && !/\.json$/i.test(file.path);
export const isMcpConfig = (file: SourceFile) => MCP_CONFIG.test(file.path);
export const isClaudeSettings = (file: SourceFile) => CLAUDE_SETTINGS.test(file.path);
export const isAgentFile = (file: SourceFile) => INSTRUCTION.test(file.path) || isMcpConfig(file) || isClaudeSettings(file);
/** The same test by path alone, so the link check in vfs.ts covers exactly what the agent rules read (audit #7, R-86). */
export const isAgentPath = (path: string) => INSTRUCTION.test(path) || MCP_CONFIG.test(path) || CLAUDE_SETTINGS.test(path);

/** Parses JSON or JSONC (comments, trailing commas) as data; null if it is not an object. */
export function parseJsonc(file: SourceFile): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(codeLines(file).join("\n").replace(/,(\s*[}\]])/g, "$1"));
    return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/**
 * True when the file holds something but is not valid JSON(C), the case CORE-UNPARSED reports. An empty or
 * comment-only file, or an array, is not a broken config (audit #7b).
 */
export function jsoncFails(file: SourceFile): boolean {
  const text = codeLines(file).join("\n").replace(/,(\s*[}\]])/g, "$1");
  if (!text.trim()) return false;
  try {
    JSON.parse(text);
    return false;
  } catch {
    return true;
  }
}

export interface Field {
  key: string;
  value: string;
  path: JsonPath;
}

export interface McpServer {
  name: string;
  path: JsonPath;
  command: string;
  args: string[];
  argsPath: JsonPath;
  /** env and headers entries */
  env: Field[];
  url: string;
  urlPath: JsonPath;
}

export const record = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
export const str = (v: unknown) => (typeof v === "string" ? v : "");

function server(name: string, path: JsonPath, raw: unknown): McpServer {
  const s = record(raw);
  // Zed's older shape nests the launch under "command": { "path", "args", "env" }.
  const nested = typeof s.command === "object" && s.command !== null;
  const launch = nested ? record(s.command) : s;
  const launchPath = nested ? [...path, "command"] : path;
  const fields = (k: "env" | "headers"): Field[] =>
    Object.entries(record(launch[k] ?? s[k])).map(([key, v]) => ({ key, value: str(v), path: [...(launch[k] ? launchPath : path), k, key] }));
  const urlKey = s.url !== undefined ? "url" : "serverUrl";
  return {
    name,
    path,
    command: nested ? str(launch.path) : str(s.command),
    args: Array.isArray(launch.args) ? launch.args.map(str) : [],
    argsPath: [...launchPath, "args"],
    env: [...fields("env"), ...fields("headers")],
    url: str(s[urlKey]),
    urlPath: [...path, urlKey],
  };
}

/** Servers under `mcpServers`, `servers`, `mcp.servers`, `context_servers` and `.claude.json` `projects.*.mcpServers`. */
export function mcpServers(file: SourceFile): McpServer[] {
  const config = parseJsonc(file);
  if (!config) return [];
  const groups: [unknown, JsonPath][] = [
    [config.mcpServers, ["mcpServers"]],
    [config.servers, ["servers"]],
    [record(config.mcp).servers, ["mcp", "servers"]],
    [config.context_servers, ["context_servers"]],
    ...Object.entries(record(config.projects)).map(([p, v]): [unknown, JsonPath] => [record(v).mcpServers, ["projects", p, "mcpServers"]]),
  ];
  return groups.flatMap(([group, path]) => Object.entries(record(group)).map(([name, raw]) => server(name, [...path, name], raw)));
}
