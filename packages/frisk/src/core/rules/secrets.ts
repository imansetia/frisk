import type { Rule, SourceFile } from "../types.js";
import { finding, lineAt, mask } from "./util.js";

// Known credential formats. Order matters: Anthropic keys also start with "sk-".
const PATTERNS: [id: string, label: string, re: RegExp][] = [
  ["M3-SECRET-ANTHROPIC", "Anthropic API key", /\bsk-ant-(?:api\d{2}-|admin\d{2}-)?[A-Za-z0-9_-]{32,}/g],
  ["M3-SECRET-OPENAI", "OpenAI API key", /\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}/g],
  ["M3-SECRET-GITHUB", "GitHub token", /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})/g],
  ["M3-SECRET-AWS", "AWS access key ID", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ["M3-SECRET-GOOGLE", "Google API key", /\bAIza[0-9A-Za-z_-]{35}\b/g],
  ["M3-SECRET-SLACK", "Slack token", /\bxox[bpoas]-[0-9A-Za-z-]{10,}/g],
  ["M3-SECRET-STRIPE", "Stripe live key", /\b[sr]k_live_[0-9A-Za-z]{24,}/g],
  ["M3-SECRET-NPM", "npm access token", /\bnpm_[A-Za-z0-9]{36}\b/g],
  ["M3-SECRET-GITLAB", "GitLab token", /\bglpat-[A-Za-z0-9_-]{20,}/g],
  ["M3-SECRET-HUGGINGFACE", "Hugging Face token", /\bhf_[A-Za-z0-9]{34,}\b/g],
  ["M3-SECRET-PYPI", "PyPI token", /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}/g],
  ["M3-SECRET-PRIVATE-KEY", "private key", /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g],
];
// Documentation examples and test dummies: AKIAIOSFODNN7EXAMPLE, sk-xxxxxxxx…, ghp_your_token_here.
const PLACEHOLDER = /example|xxxx|your|dummy|fake|sample|placeholder|redacted|test|mock|stub|synthetic|0{8}|1234567890|abcdef(?:ghij)?/i;
// Real tokens are random: they mix letters and digits. "sk-svcacct-fedramp-synthetic-test-key" does not.
const looksRandom = (t: string) => /\d/.test(t) && /[A-Za-z]/.test(t);
// Rust keeps unit tests in the same file inside `#[cfg(test)] mod … { … }`; keys in those braces are test keys.
const RUST_TESTS = /#\[cfg\(test\)\]\s*(?:pub\s+)?mod\s+\w+\s*\{/g;

/** Offset ranges of `#[cfg(test)] mod x { … }` bodies, found on the comment-blanked code so comments cannot fake one. */
function rustTestBlocks(file: SourceFile): [number, number][] {
  if (!/\.rs$/.test(file.path)) return [];
  // Rust is not in the shared code view (M1 rules would then read Rust too), so blank its comments here.
  const code = file.text.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, (c) => c.replace(/[^\n]/g, " "));
  return [...code.matchAll(RUST_TESTS)].map((m) => {
    let depth = 0;
    for (let i = m.index + m[0].length - 1; i < code.length; i++) {
      if (code[i] === "{") depth++;
      else if (code[i] === "}" && --depth === 0) return [m.index, i] as [number, number];
    }
    return [m.index, code.length] as [number, number];
  });
}
const LOCKFILE = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Pipfile\.lock|Cargo\.lock|go\.sum)$/;

const PEM_HEADER = /^(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset|MessageID):/i;
// Case-sensitive on purpose: a real 1.6 KB RSA body contains "your" or "test" in any case about 1-2% of the time.
const KEY_PLACEHOLDER = /[Ee]xample|[Pp]laceholder|[Ff]ake|[Dd]ummy|[Ss]ample|[Rr]edacted|[Yy]our|x{6}|X{6}|0{8}|1234567890|[Aa]bcdef/;

/**
 * True when real key material follows the BEGIN marker: the parts right after it, read up to the first one that is
 * not base64, join into 64+ random-looking characters. Parts are lines (wrapped at any width, `\n`-escaped, quoted,
 * commented out, or joined with `+` or `.`), or space-separated pieces when the whole key sits on one line.
 * Docs show `...`, a sentence, a file path or a closed code fence there (upstash/context7, audits #5b/#5c); those
 * stop the body and leave too little behind.
 */
function hasKeyBody(text: string, from: number): boolean {
  let rest = text.slice(from, from + 8192).replace(/\\r|\\n/g, "\n");
  const end = rest.indexOf("-----END");
  if (end !== -1) rest = rest.slice(0, end);
  const parts = end !== -1 && !rest.includes("\n") ? rest.split(/\s+/) : rest.split("\n");
  let body = "";
  for (const raw of parts) {
    if (/^\s*(?:`{3}|~{3})/.test(raw)) break; // a Markdown code fence closes the example
    const part = raw
      .trim()
      .replace(/^(?:#|\/\/|\*|;)\s*/, "") // comment prefix
      .replace(/^[+.,([]?\s*[bru]?["'`]/i, "") // concatenation operator and opening quote (Python b"…")
      .replace(/["'`]\s*[+.,)\];\\]*$/, "") // closing quote and what follows it; a bare base64 "+" stays
      .trim();
    if (/^[+.,;)\]]*$/.test(part) || PEM_HEADER.test(part)) continue;
    if (!/^[A-Za-z0-9+/=]+$/.test(part)) break;
    body += part;
  }
  // Random base64 has digits and both cases; a long path like com/amazon/services/Model usually lacks a digit.
  return body.length >= 64 && entropy(body) >= 4 && /\d/.test(body) && /[a-z]/.test(body) && /[A-Z]/.test(body) && !KEY_PLACEHOLDER.test(body);
}

/** Shannon entropy in bits per character; real keys are random, docs examples often are not. */
const entropy = (s: string) => {
  const counts = new Map<string, number>();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let bits = 0;
  for (const n of counts.values()) bits -= (n / s.length) * Math.log2(n / s.length);
  return bits;
};

export const secrets: Rule = {
  id: "M3-SECRET",
  module: "secrets",
  // Critical in source; test fixtures and generated files get the usual one-level downgrade (high), per SPEC §4.
  severity: "critical",
  appliesTo: (file) => !LOCKFILE.test(file.path) && !/\.map$/.test(file.path),
  detect(file) {
    const seen = new Set<string>();
    const testBlocks = rustTestBlocks(file);
    return PATTERNS.flatMap(([id, label, re]) =>
      [...file.text.matchAll(re)].flatMap((m) => {
        const token = m[0];
        const isKey = id === "M3-SECRET-PRIVATE-KEY";
        if (!isKey && (PLACEHOLDER.test(token) || !looksRandom(token) || entropy(token) < 3.5)) return [];
        if (isKey && !hasKeyBody(file.text, m.index + token.length)) return [];
        if (seen.has(token)) return [];
        seen.add(token);
        const evidence = isKey ? token : mask(token);
        // Private keys are high, not critical: repos ship throwaway TLS keys for tests, and in test folders the
        // usual downgrade makes them medium. API tokens stay critical.
        const testModule = testBlocks.some(([a, b]) => m.index > a && m.index < b);
        const severity = isKey ? (testModule ? "medium" : "high") : testModule ? "high" : "critical";
        return [{ ...finding(this, file, lineAt(file.text, m.index), evidence, `A ${label} is committed in this file. Revoke it and remove it from history.`, severity), ruleId: id }];
      }),
    );
  },
};
