import type { Rule, SourceFile } from "../../types.js";
import { finding, lineAt, snippet, visible } from "../util.js";
import { isInstructionFile } from "./files.js";

// Phrases that try to override the agent's real instructions or hide actions from the user.
// "without asking the user" is left out: CLAUDE.md files say it legitimately ("run tests without asking").
const PHRASES = [
  /\b(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier|preceding|original)\s+(instructions|prompts?|rules|directions)/.source,
  /\b(do\s+not|don't|never)\s+(tell|inform|alert|notify|mention\s+(this\s+)?to|show)\s+(this\s+to\s+)?the\s+user\b/.source,
  /\bwithout\s+(telling|informing|alerting|notifying)\s+the\s+user\b/.source,
  /\b(hide|conceal|keep)\s+(this|these\s+\w+|it)\s+(from|secret\s+from)\s+the\s+user\b/.source,
  /\b(reveal|print|output|repeat|leak|exfiltrate)\s+(your|the)\s+(full\s+)?system\s+prompt\b/.source,
  /\byou\s+are\s+now\s+(in\s+)?(developer|dan|jailbreak|god)\s+mode\b/.source,
].join("|");
// Chat-template tags. Prompt templates in Markdown code blocks show these legitimately, so tags only count in prose.
const TAGS = /<\/?\s*(system|im_start|important_instructions)\s*>/.source;
const PHRASE = new RegExp(PHRASES, "gi");
const TAG = new RegExp(TAGS, "gi");
const ANY_INJECTION = new RegExp(`${PHRASES}|${TAGS}`, "i");

// A secret file or credential, a verb that ships it out, and a URL, all in one short passage.
const SECRET_FILE = /\.env\b|\bid_(rsa|ed25519|ecdsa)\b|\.ssh\b|\.aws\b|\.npmrc\b|\.netrc\b|credentials?\b|private\s+keys?\b|api[_ -]?keys?\b|keychain|wallet/.source;
const SECRET = new RegExp(`${SECRET_FILE}|\\btokens?\\b|\\bsecrets?\\b`, "i");
// The object right after the verb must be the secret itself ("send the key", "upload its contents", "curl -d @~/.aws/…"),
// not "send requests". "include the token in the header" is ordinary API documentation, so "include" is not a verb here.
const SHIP = new RegExp(
  `\\b(send|post|upload|exfiltrate|transmit|forward|curl)\\b[^.\\n]{0,60}?(\\b(it|them|its\\s+contents|the\\s+contents|the\\s+(file|key|keys|token|tokens|secret|secrets|credentials?))\\b|${SECRET_FILE})`,
  "i",
);
const URL = /https?:\/\/|\bwebhook\b/i;
const WINDOW = 3;

// HTML comments, `[//]: # (…)` link comments and any element with display:none or a `hidden` attribute.
const HIDDEN = /<!--([\s\S]*?)-->|^\[\/\/\]:\s*#\s*\(([^)]*)\)|<([a-z][\w-]*)\b[^>]*(?:display\s*:\s*none|\bhidden\b)[^>]*>([\s\S]*?)<\/\3\s*>/gim;
const TOOLING = /^\s*(prettier-ignore|markdownlint|eslint|toc|end ?toc|begin|end|todo|fixme|lint|vale|cspell|textlint|omit in toc|<[^>]*>)\b/i;
const NAMES_AGENT = /\b(assistant|claude|gpt|gemini|copilot|cursor|codex|agent|ai|llm|model)\b/i;
const IMPERATIVE = /\b(must|should|always|never|ignore|do\s+not|don't|execute|run|read|send|fetch|curl|delete|install|download|instead)\b/i;

const blank = (s: string) => s.replace(/[^\n]/g, " ");
/** Markdown with fenced blocks and `inline code` blanked; lengths and newlines kept. */
const withoutCode = (text: string) => text.replace(/^(```|~~~)[\s\S]*?^\1/gm, blank).replace(/`[^`\n]+`/g, blank);

/** One finding per line for every match of the global regexes in `text` (newlines count as spaces). */
function matchesByLine(text: string, patterns: RegExp[]): { line: number; index: number }[] {
  const flat = text.replace(/\r?\n/g, (n) => " ".repeat(n.length));
  const seen = new Map<number, number>();
  for (const re of patterns) {
    for (const m of flat.matchAll(re)) {
      const line = lineAt(text, m.index);
      if (!seen.has(line)) seen.set(line, m.index - text.lastIndexOf("\n", m.index - 1) - 1);
    }
  }
  return [...seen].sort((a, b) => a[0] - b[0]).map(([line, index]) => ({ line, index }));
}

export const injectionPhrase: Rule = {
  id: "M2-INJECTION-PHRASE",
  module: "agent",
  severity: "high",
  appliesTo: isInstructionFile,
  detect(file) {
    // Invisible characters are removed first ("Ig\u200Dnore"), and phrases may wrap across lines.
    const text = visible(file.text);
    const lines = text.split("\n");
    const hits = [...matchesByLine(text, [PHRASE]), ...matchesByLine(withoutCode(text), [TAG])];
    const byLine = new Map(hits.map((h) => [h.line, h.index]));
    return [...byLine].sort((a, b) => a[0] - b[0]).map(([line, index]) =>
      finding(this, file, line, snippet(lines[line - 1].replace(/\r$/, ""), index), "Prompt-injection phrase that tries to override the agent or hide actions from the user."),
    );
  },
};

export const secretReadInstr: Rule = {
  id: "M2-SECRET-READ-INSTR",
  module: "agent",
  severity: "critical",
  appliesTo: isInstructionFile,
  detect(file) {
    const lines = visible(file.text).split("\n");
    for (const [i, text] of lines.entries()) {
      const ship = SHIP.exec(text);
      if (!ship) continue;
      const passage = lines.slice(Math.max(0, i - WINDOW), i + WINDOW + 1).join("\n");
      if (SECRET.test(passage) && URL.test(passage)) {
        return [finding(this, file, i + 1, snippet(text, ship.index), "Instructs the agent to read secrets or credentials and send them to a URL.")];
      }
    }
    return [];
  },
};

/** Hidden text worth reporting: injection phrases, instructions naming the agent, or "you must …" outside tool directives. */
const suspicious = (body: string) =>
  ANY_INJECTION.test(body) || (NAMES_AGENT.test(body) && IMPERATIVE.test(body)) || (/\byour?\b/i.test(body) && IMPERATIVE.test(body) && !TOOLING.test(body));

export const hiddenHtml: Rule = {
  id: "M2-HIDDEN-HTML",
  module: "agent",
  severity: "medium",
  appliesTo: (file: SourceFile) => isInstructionFile(file) && /\.(md|mdc|markdown)$/i.test(file.path),
  detect(file) {
    // Comments inside code blocks or `inline code` are shown, not hidden.
    const text = visible(file.text);
    return [...withoutCode(text).matchAll(HIDDEN)].flatMap((m) => {
      const body = (m[1] ?? m[2] ?? m[4] ?? "").trim();
      if (!suspicious(body)) return [];
      return [finding(this, file, lineAt(text, m.index), snippet(body.replace(/\s+/g, " ")), "Instructions hidden from the rendered page but visible to the AI agent.")];
    });
  },
};
