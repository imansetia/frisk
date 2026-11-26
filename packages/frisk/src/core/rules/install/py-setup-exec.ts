import type { Rule } from "../../types.js";
import { codeLines, finding, snippet } from "../util.js";

const RISKY = new RegExp(
  [
    /\b(os\.system|os\.popen|exec|eval|__import__|urlopen|urlretrieve)\s*\(/.source,
    /\burllib\.request\b|\bhttp\.client\b|\bhttpx\b|\brequests\.(get|post)\s*\(|\bsocket\.socket\s*\(|\bbase64\.b64decode\s*\(/.source,
    /\bfrom\s+os\s+import\b.*\b(system|popen)\b|\bfrom\s+base64\s+import\b|\bfrom\s+urllib(\.request)?\s+import\b/.source,
  ].join("|"),
);
// subprocess is common in setup.py (git describe, compilers); only flag it when it runs a shell or the network.
const SUBPROCESS_SHELL = /\bsubprocess\.\w+\s*\(.*(\b(curl|wget|powershell)\b|\b(ba)?sh\s+-c\b|["'](\/bin\/)?(ba)?sh["']\s*,\s*["']-c["'])/;
// exec(open("pkg/__version__.py").read()) or exec(f.read(), about) is the classic, harmless way to read a version.
// A bare exec(resp.read()) without a namespace dict is not.
const VERSION_EXEC = /\bexec\s*\(\s*(open\s*\(|compile\s*\(\s*open|\w+\.read\(\)\s*,\s*\w+)/;

export const pySetupExec: Rule = {
  id: "M1-PY-SETUP-EXEC",
  module: "install",
  severity: "high",
  appliesTo: (file) => /(^|\/)setup\.py$/.test(file.path),
  detect(file) {
    return codeLines(file).flatMap((text, i) => {
      const m = RISKY.exec(text) ?? SUBPROCESS_SHELL.exec(text);
      if (!m || (m[1] === "exec" && VERSION_EXEC.test(text))) return [];
      return [finding(this, file, i + 1, snippet(file.lines[i], m.index),
        "setup.py runs commands, evaluates code or uses the network when the package is installed.")];
    });
  },
};
