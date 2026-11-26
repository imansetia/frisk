import type { Rule } from "../../types.js";
import { CODE_FILE, finding, isComment, snippet } from "../util.js";

const LONG_LITERAL = /["'`]([A-Za-z0-9+/]{200,}={0,2}|[0-9a-fA-F]{200,})["'`]/g;
// A sink called directly on a decoder: eval(atob(…)), exec(base64.b64decode(…)), Function(Buffer.from(…)…).
const SINK_ON_DECODE =
  /\b(eval|Function|exec|execSync|spawnSync|runInThisContext|runInNewContext|compile)\s*\(\s*(?:[\w$]+\.)*(atob|from|b64decode|decodestring|decodebytes|fromhex|unhexlify|decompress|unescape|decodeURIComponent)\s*\(/;
// A long literal decoded on its own line, with a sink elsewhere in the file (const p = atob("…"); …; eval(p)).
const DECODED_LITERAL = /\b(atob|Buffer\.from|b64decode|decodebytes|bytes\.fromhex|unhexlify)\s*\(\s*["'`][A-Za-z0-9+/=]{200,}/;
const SINK = /\b(eval|exec|execSync)\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(\s*[\w$]+\s*\)/;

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
  appliesTo: (path) => CODE_FILE.test(path),
  detect(file) {
    if (![...file.text.matchAll(LONG_LITERAL)].some((m) => highEntropy(m[1]))) return [];
    const hasSink = SINK.test(file.text);
    for (const [i, text] of file.lines.entries()) {
      if (isComment(file.path, text)) continue;
      const m = SINK_ON_DECODE.exec(text) ?? (hasSink ? DECODED_LITERAL.exec(text) : null);
      if (m) return [finding(this, file, i + 1, snippet(text, m.index), "Decodes a long encoded blob and executes it.")];
    }
    return [];
  },
};
