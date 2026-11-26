import type { Rule } from "../../types.js";
import { matchLines } from "../util.js";

export const vscodeAutorun: Rule = {
  id: "M1-VSCODE-AUTORUN",
  module: "install",
  severity: "high",
  appliesTo: (path) => /(^|\/)\.vscode\/tasks\.json$/i.test(path),
  detect(file) {
    return matchLines(this, file, /"runOn"\s*:\s*"folderOpen"/, "A VS Code task runs automatically as soon as the folder is opened.");
  },
};
