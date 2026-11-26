import type { Rule } from "../types.js";
import { exfil } from "./install/exfil.js";
import { exfilEndpoint } from "./install/exfil-endpoint.js";
import { hookPresent, hookRemoteExec } from "./install/hooks.js";
import { obfuscatedEval } from "./install/obfuscated-eval.js";
import { pipeShell } from "./install/pipe-shell.js";
import { pySetupExec } from "./install/py-setup-exec.js";
import { vscodeAutorun } from "./install/vscode-autorun.js";

export const RULES: Rule[] = [
  hookRemoteExec,
  hookPresent,
  pySetupExec,
  pipeShell,
  obfuscatedEval,
  exfil,
  exfilEndpoint,
  vscodeAutorun,
];
