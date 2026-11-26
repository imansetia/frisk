import type { Edit, Rule, SourceFile } from "../../types.js";
import { finding, isScript, lineAt, snippet } from "../util.js";
import { isAgentFile } from "./files.js";

// Unicode Tags (U+E0000–E007F) render as nothing but carry ASCII; LLMs read them. The only legitimate use is a
// subdivision flag emoji (🏴 + 2–7 lowercase tag letters + cancel tag), which is matched first and kept.
const TAGS_OR_FLAG = /(\u{1F3F4}[\u{E0061}-\u{E007A}]{2,7}\u{E007F})|[\u{E0000}-\u{E007F}]+/gu;
const BIDI = /[\u202A-\u202E\u2066-\u2069]/g;
const BIDI_ANY = new RegExp(BIDI.source); // non-global: .test() on a /g regex keeps state between calls
// Zero-width and soft-hyphen characters, Variation Selectors Supplement (another way to smuggle bytes), and a
// ZWJ that touches an ASCII letter or digit ("ig\u200Dnore"). A ZWJ between emoji, and a BOM at the very start of
// the file, are normal.
const ZERO_WIDTH = /[\u00AD\u200B\u200C\u200E\u200F\u2060-\u2064\u{E0100}-\u{E01EF}]|(?<=[A-Za-z0-9])\u200D|\u200D(?=[A-Za-z0-9])|(?<!^)\uFEFF/gu;

const hiddenTags = (line: string) => [...line.matchAll(TAGS_OR_FLAG)].filter((m) => !m[1]).map((m) => m[0]);
const decodeTags = (s: string) =>
  [...s].map((c) => String.fromCharCode(c.codePointAt(0)! - 0xe0000)).join("").replace(/[^\x20-\x7E]/g, "");
const show = (s: string) =>
  s.replace(/[\u00AD\u202A-\u202E\u2066-\u2069\u200B-\u200F\u2060-\u2064\uFEFF]|[\u{E0100}-\u{E01EF}]/gu, (c) => `<U+${c.codePointAt(0)!.toString(16).toUpperCase()}>`);

/** Edits deleting every match of `re` (a global regex) except matches whose group 1 is set (kept flags). */
const deleteAll = (file: SourceFile, re: RegExp): Edit[] =>
  [...file.text.matchAll(re)].filter((m) => !m[1]).map((m) => ({ start: m.index, end: m.index + m[0].length, text: "" }));

export const unicodeTags: Rule = {
  id: "M2-UNICODE-TAGS",
  module: "agent",
  severity: "critical",
  appliesTo: () => true, // tags have no legitimate use outside flag emoji, in any file
  detect(file) {
    return file.lines.flatMap((text, i) => {
      const hits = hiddenTags(text);
      return hits.length
        ? [finding(this, file, i + 1, `Hidden text: "${snippet(hits.map(decodeTags).join(" "))}"`,
            "Invisible Unicode Tag characters smuggle text that AI models read but people cannot see.")]
        : [];
    });
  },
  fix: (file) => deleteAll(file, TAGS_OR_FLAG),
};

export const bidi: Rule = {
  id: "M2-BIDI",
  module: "agent",
  severity: "high",
  // Agent files anywhere; package.json and CI workflows (they run code); source code except its own tests,
  // where text-handling libraries keep bidi characters as fixtures.
  appliesTo: (file) =>
    isAgentFile(file) ||
    /(^|\/)package\.json$|(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(file.path) ||
    (isScript(file) && file.context !== "test"),
  detect(file) {
    return file.lines.flatMap((text, i) =>
      BIDI_ANY.test(text) ? [finding(this, file, i + 1, snippet(show(text)), "Bidirectional override characters make text display differently from how it is read (Trojan Source).")] : [],
    );
  },
  fix: (file) => deleteAll(file, BIDI),
};

export const zeroWidth: Rule = {
  id: "M2-ZERO-WIDTH",
  module: "agent",
  severity: "medium",
  appliesTo: isAgentFile,
  detect(file) {
    // One finding per file: a single hidden character is enough to review, the count shows the extent.
    const hits = [...file.text.matchAll(ZERO_WIDTH)];
    if (!hits.length) return [];
    const line = lineAt(file.text, hits[0].index);
    return [finding(this, file, line, snippet(show(file.lines[line - 1])),
      `${hits.length} invisible character(s) in an AI agent file; they can split words to dodge filters or hide text.`)];
  },
  fix: (file) => deleteAll(file, ZERO_WIDTH),
};
