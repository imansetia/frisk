import type { Rule } from "../../types.js";
import { codeLines, finding, isScript, snippet } from "../util.js";

const LONG_LITERAL = /["'`]([A-Za-z0-9+/]{200,}={0,2}|[0-9a-fA-F]{200,})["'`]/g;
// `(?<![.\w$])` keeps method calls like /re/.exec(…) out; child_process.exec stays in explicitly.
const SINK_NAME = /(?<![.\w$])(eval|Function|exec|execSync|spawnSync|runInThisContext|runInNewContext|compile)|\b(child_process|cp)\.(exec|execSync)/.source;
// A sink called directly on a decoder: eval(atob(…)), exec(base64.b64decode(…)), Function(Buffer.from(…)…).
const SINK_ON_DECODE = new RegExp(
  `(${SINK_NAME})\\s*\\(\\s*(?:[\\w$]+\\.)*(atob|from|b64decode|decodestring|decodebytes|fromhex|unhexlify|decompress|unescape|decodeURIComponent)\\s*\\(`,
);
// With a long blob and a sink in the file, any decoder counts, even on a variable: c = Buffer.from(b, "base64"); eval(c).
const DECODER = /\batob\s*\(|\bBuffer\.from\s*\([^)]*["'`](base64|hex)["'`]|\b(b64decode|decodebytes|decodestring|unhexlify)\s*\(|\bbytes\.fromhex\s*\(/;
const SINK = /(?<![.\w$])(eval|exec|execSync)\s*\(|\b(child_process|cp)\.(exec|execSync)\s*\(|\bnew\s+Function\s*\(|(?<![.\w$])Function\s*\(\s*[\w$]+\s*\)|\bvm\.run\w*\s*\(/;

/** Shannon entropy in bits per character. Random base64 is ~6, padding like "AAAA…" is ~0. */
export function entropy(s: string): number {
  const counts = new Map<string, number>();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let bits = 0;
  for (const n of counts.values()) bits -= (n / s.length) * Math.log2(n / s.length);
  return bits;
}

const highEntropy = (literal: string) => entropy(literal) >= (/^[0-9a-fA-F]+$/.test(literal) ? 3 : 4);

export const obfuscatedEval: Rule = {
  id: "M1-OBFUSCATED-EVAL",
  module: "install",
  severity: "critical",
  appliesTo: isScript,
  detect(file) {
    const lines = codeLines(file);
    const code = lines.join("\n");
    if (![...code.matchAll(LONG_LITERAL)].some((m) => highEntropy(m[1]))) return [];
    const hasSink = SINK.test(code);
    for (const re of hasSink ? [SINK_ON_DECODE, DECODER] : [SINK_ON_DECODE]) {
      for (const [i, text] of lines.entries()) {
        const m = re.exec(text);
        if (m) return [finding(this, file, i + 1, snippet(file.lines[i], m.index), "Decodes a long encoded blob and executes it.")];
      }
    }
    return [];
  },
};
