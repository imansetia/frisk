import type { Rule } from "../types.js";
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
  ["M3-SECRET-PRIVATE-KEY", "private key", /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g],
];
// Documentation examples and test dummies: AKIAIOSFODNN7EXAMPLE, sk-xxxxxxxx…, ghp_your_token_here.
const PLACEHOLDER = /example|xxxx|your|dummy|fake|sample|placeholder|redacted|test|mock|stub|synthetic|0{8}|1234567890|abcdef(?:ghij)?/i;
// Real tokens are random: they mix letters and digits. "sk-svcacct-fedramp-synthetic-test-key" does not.
const looksRandom = (t: string) => /\d/.test(t) && /[A-Za-z]/.test(t);
// Rust keeps unit tests in the same file after #[cfg(test)]; keys there are test keys.
const RUST_TESTS = /#\[cfg\(test\)\]/;
const LOCKFILE = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Pipfile\.lock|Cargo\.lock|go\.sum)$/;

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
    return PATTERNS.flatMap(([id, label, re]) =>
      [...file.text.matchAll(re)].flatMap((m) => {
        const token = m[0];
        const isKey = id === "M3-SECRET-PRIVATE-KEY";
        if (!isKey && (PLACEHOLDER.test(token) || !looksRandom(token) || entropy(token) < 3.5)) return [];
        if (seen.has(token)) return [];
        seen.add(token);
        const evidence = isKey ? token : mask(token);
        // Private keys are high, not critical: repos ship throwaway TLS keys for tests, and in test folders the
        // usual downgrade makes them medium. API tokens stay critical.
        const testModule = /\.rs$/.test(file.path) && (RUST_TESTS.exec(file.text)?.index ?? Infinity) < m.index;
        const severity = isKey ? (testModule ? "medium" : "high") : testModule ? "high" : "critical";
        return [{ ...finding(this, file, lineAt(file.text, m.index), evidence, `A ${label} is committed in this file. Revoke it and remove it from history.`, severity), ruleId: id }];
      }),
    );
  },
};
