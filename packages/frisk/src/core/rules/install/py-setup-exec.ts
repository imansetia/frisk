import type { Rule } from "../../types.js";
import { finding, isComment, snippet } from "../util.js";

const RISKY =
  /\b(os\.system|os\.popen|exec|eval|__import__|urlopen|urlretrieve)\s*\(|\burllib\.request\b|\brequests\.(get|post)\s*\(|\bsocket\.socket\s*\(|\bbase64\.b64decode\s*\(/;
// subprocess is common in setup.py (git describe, compilers); only flag it when it shells out to the network.
const SUBPROCESS_NET = /\bsubprocess\.\w+\s*\(.*\b(curl|wget|powershell|bash\s+-c|sh\s+-c)\b/;
// exec(open("pkg/__version__.py").read()) is the classic, harmless way to read a version.
const VERSION_EXEC = /\bexec\s*\(\s*(open\s*\(|compile\s*\(\s*open|\w+\.read\s*\()/;

export const pySetupExec: Rule = {
  id: "M1-PY-SETUP-EXEC",
  module: "install",
  severity: "high",
  appliesTo: (path) => /(^|\/)setup\.py$/.test(path),
  detect(file) {
    return file.lines.flatMap((text, i) => {
      if (isComment(file.path, text)) return [];
      const m = RISKY.exec(text) ?? SUBPROCESS_NET.exec(text);
      if (!m || (m[1] === "exec" && VERSION_EXEC.test(text))) return [];
      return [finding(this, file, i + 1, snippet(text, m.index),
        "setup.py runs commands, evaluates code or uses the network when the package is installed.")];
    });
  },
};
