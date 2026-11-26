import type { Rule } from "../../types.js";
import { codeLines, finding, snippet } from "../util.js";

// Across lines and after JSONC comments are blanked: "runOn":\n /* x */ "folderOpen".
const AUTORUN = /"runOn"\s*:\s*"folderOpen"/;

export const vscodeAutorun: Rule = {
  id: "M1-VSCODE-AUTORUN",
  module: "install",
  severity: "high",
  appliesTo: (file) => /(^|\/)\.vscode\/tasks\.json$/i.test(file.path),
  detect(file) {
    // JSON allows \u escapes anywhere in a string ("folderOpen"); they never contain newlines, so lines still line up.
    const code = codeLines(file)
      .join("\n")
      .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)));
    const m = AUTORUN.exec(code);
    if (!m) return [];
    const line = code.slice(0, m.index).split("\n").length;
    return [finding(this, file, line, snippet(file.lines[line - 1]), "A VS Code task runs automatically as soon as the folder is opened.")];
  },
};
