import type { Rule } from "../../types.js";
import { codeLines, finding, isShellScript, snippet } from "../util.js";

const SHELL = /(\/(usr\/)?(local\/)?bin\/)?(ba|z|da|k)?sh\b/.source;
// Interpreters only execute stdin as a program when given no script argument (`| python3 -m json.tool` just parses).
const STDIN_INTERPRETER = /(\/(usr\/)?(local\/)?bin\/)?(python3?|node|perl|ruby|pwsh)(\s+-)?\s*($|[;&|)])/.source;
const PIPE = new RegExp(
  [
    `\\b(curl|wget)\\b[^|\\n]*\\|\\s*(sudo\\s+(-\\S+\\s+)*)?(env\\s+)?(${SHELL}|${STDIN_INTERPRETER})`,
    /\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|\n]*\|\s*(iex|Invoke-Expression)\b/.source,
    /\b(iex|Invoke-Expression)\s*\(?\s*\(?\s*(New-Object\s+Net\.WebClient|iwr|irm)\b/.source,
    /\b((ba|z|da|k)?sh|source|\.)\s+<\(\s*(curl|wget)\b/.source, // bash <(curl …)
    /\beval\s+["']?\$\(\s*(curl|wget)\b/.source, // eval "$(curl …)"
  ].join("|"),
  "i",
);
const DOCKERFILE = /(^|\/)(Dockerfile[^/]*|[^/]+\.dockerfile)$/i;

/** Code lines with `\`-continued lines joined onto their first line. */
function logicalLines(lines: string[]): { index: number; text: string }[] {
  const out: { index: number; text: string }[] = [];
  let open: { index: number; text: string } | null = null;
  for (const [i, line] of lines.entries()) {
    const continued = /\\\s*$/.test(line);
    const part = continued ? line.replace(/\\\s*$/, " ") : line;
    if (open) open.text += part;
    else open = { index: i, text: part };
    if (!continued) {
      out.push(open);
      open = null;
    }
  }
  if (open) out.push(open);
  return out;
}

export const pipeShell: Rule = {
  id: "M1-PIPE-SHELL",
  module: "install",
  severity: "high",
  appliesTo: isShellScript,
  detect(file) {
    // Inside a Docker build the script runs in a container, not on the user's machine.
    const severity = DOCKERFILE.test(file.path) ? "medium" : "high";
    return logicalLines(codeLines(file)).flatMap(({ index, text }) => {
      const m = PIPE.exec(text);
      return m
        ? [finding(this, file, index + 1, snippet(text, m.index), "Downloads a script and pipes it straight into an interpreter.", severity)]
        : [];
    });
  },
};
