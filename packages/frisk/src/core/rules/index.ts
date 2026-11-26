import type { Rule } from "../types.js";
import { claudeAllowAll } from "./agent/claude-settings.js";
import { hiddenHtml, injectionPhrase, secretReadInstr } from "./agent/instructions.js";
import { inlineSecret, mcpFsRoot, mcpRemoteHttp, mcpShell, mcpUnpinned } from "./agent/mcp.js";
import { bidi, unicodeTags, zeroWidth } from "./agent/unicode.js";
import { exfil } from "./install/exfil.js";
import { exfilEndpoint } from "./install/exfil-endpoint.js";
import { hookPresent, hookRemoteExec } from "./install/hooks.js";
import { obfuscatedEval } from "./install/obfuscated-eval.js";
import { pipeShell } from "./install/pipe-shell.js";
import { pySetupExec } from "./install/py-setup-exec.js";
import { vscodeAutorun } from "./install/vscode-autorun.js";

export const RULES: Rule[] = [
  // M1 install-time attack & backdoor
  hookRemoteExec,
  hookPresent,
  pySetupExec,
  pipeShell,
  obfuscatedEval,
  exfil,
  exfilEndpoint,
  vscodeAutorun,
  // M2 AI agent & MCP
  unicodeTags,
  bidi,
  zeroWidth,
  injectionPhrase,
  secretReadInstr,
  hiddenHtml,
  mcpFsRoot,
  mcpUnpinned,
  mcpShell,
  mcpRemoteHttp,
  inlineSecret,
  claudeAllowAll,
];
