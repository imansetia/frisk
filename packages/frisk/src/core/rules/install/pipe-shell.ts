import type { Rule } from "../../types.js";
import { finding, isComment, snippet } from "../util.js";

const PIPE =
  /\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+(-\S+\s+)*)?(env\s+)?(ba|z|da|k)?sh\b|\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|\n]*\|\s*(iex|Invoke-Expression)\b|\b(iex|Invoke-Expression)\s*\(?\s*\(?\s*(New-Object\s+Net\.WebClient|iwr|irm)\b/i;
const DOCKERFILE = /(^|\/)(Dockerfile[^/]*|[^/]+\.dockerfile)$/i;

export const pipeShell: Rule = {
  id: "M1-PIPE-SHELL",
  module: "install",
  severity: "high",
  appliesTo: (path) =>
    /\.(sh|bash|zsh|ps1|psm1|bat|cmd|mk)$/i.test(path) || /(^|\/)(GNUmakefile|Makefile)$/.test(path) || DOCKERFILE.test(path),
  detect(file) {
    // Inside a Docker build the script runs in a container, not on the user's machine.
    const severity = DOCKERFILE.test(file.path) ? "medium" : "high";
    return file.lines.flatMap((text, i) => {
      const m = isComment(file.path, text) ? null : PIPE.exec(text);
      return m
        ? [finding(this, file, i + 1, snippet(text, m.index), "Downloads a script and pipes it straight into a shell.", severity)]
        : [];
    });
  },
};
