import { styleText } from "node:util";
import { doNotInstall } from "../core/patch/index.js";
import type { Finding, Report, Severity, Verdict } from "../core/types.js";

const VERDICT_COLOR: Record<Verdict, "green" | "yellow" | "red"> = { SAFE: "green", CAUTION: "yellow", DANGEROUS: "red" };
const SEVERITY_COLOR: Record<Severity, "red" | "magenta" | "yellow" | "gray"> = {
  critical: "red",
  high: "magenta",
  medium: "yellow",
  low: "gray",
};

// Text from the scanned repo (paths, evidence, server names, errors) must not drive the terminal or forge lines:
// no ANSI escapes, control characters or newlines, no line/paragraph separators, bidi or invisible characters.
export const clean = (s: string) =>
  s.replace(/[\u0000-\u001f\u007f-\u009f\u00AD\u061C\u200B-\u200F\u2028\u2029\u202A-\u202E\u2060-\u2069\uFEFF\u{E0000}-\u{E01EF}]/gu, "\uFFFD");

/** The AI label for one finding, if the triage gave one. AI text is untrusted too: it is cleaned like repo text. */
// By position, not (rule, file, line): two findings on one line keep their own labels.
const aiFor = (report: Report, f: Finding) => report.ai?.triage.find((t) => t.index === report.findings.indexOf(f));
const AI_LABEL = { real: "real", likely_fp: "likely false positive" };

export function render(report: Report): string {
  const out = [
    "",
    `${styleText("bold", "Frisk")}  ${clean(report.target)}${report.ref && report.ref !== "HEAD" ? `@${clean(report.ref)}` : ""}`,
    `${styleText(["bold", VERDICT_COLOR[report.verdict]], report.verdict)}  score ${report.score}/100  ` +
      styleText("dim", `${report.scannedFiles} files scanned, ${report.skippedFiles} skipped, ${report.durationMs} ms`),
    "",
  ];
  if (!report.findings.length) out.push(styleText("dim", "No findings."));
  for (const f of report.findings) {
    out.push(
      `  ${styleText(SEVERITY_COLOR[f.severity], f.severity.toUpperCase().padEnd(8))} ${f.ruleId}  ${clean(f.file)}:${f.line}` +
        (f.context === "source" ? "" : styleText("dim", ` (${f.context})`)),
      `           ${clean(f.message)}`,
      styleText("dim", `           > ${clean(f.evidence)}`),
    );
    const ai = aiFor(report, f);
    if (ai) out.push(styleText("cyan", `           AI: ${AI_LABEL[ai.label]}, ${clean(ai.reason)}`));
  }
  out.push("");
  for (const note of report.notes ?? []) out.push(styleText("dim", `Note: ${clean(note)}`));
  if (report.notes?.length) out.push("");
  if (report.ai) out.push(styleText("cyan", `AI summary (${clean(report.ai.model)}, does not change the score): ${clean(report.ai.summary)}`), "");
  if (doNotInstall(report.findings)) {
    out.push(styleText(["bold", "red"], "Do not install: this repo runs attack code on install. No patches are offered."), "");
  } else if (report.patches.length) {
    out.push(styleText("cyan", `${report.patches.length} patch(es) available. Print them with: friskr scan <target> --patch > fixes.diff`), "");
  }
  return out.join("\n");
}

/**
 * Repo text made inert for Markdown: no HTML or entities, no table breaks, no code spans, links, autolinks or math,
 * no @mentions and no issue references (a PR comment would notify people and add cross-references to other issues).
 * Checked against GitHub's Markdown API (26-27 Nov): GitHub decodes entities and backslash escapes before it looks
 * for mentions, references and math, and "\|" still splits a table row. So "@", "#" and "$" become full-width
 * characters, "|" an entity, "GH-1" gets a non-breaking hyphen and "issues/1" a full-width slash.
 */
const MD_CHAR: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", "|": "&#124;", "@": "＠", "#": "＃", $: "＄" };
const md = (s: string) =>
  clean(s)
    .replace(/[\\`*_[\]|<>#~@&$]/g, (c) => MD_CHAR[c] ?? `\\${c}`)
    .replace(/:\/\//g, "&#58;//")
    .replace(/www\./gi, (w) => `${w.slice(0, 3)}&#46;`)
    .replace(/\b(gh)-(?=\d)/gi, "$1&#8209;")
    .replace(/\b(issues|pull|pulls|discussions)\/(?=\d)/gi, "$1／");

const MD_LIMIT = 50;

/** A Markdown summary for CI job summaries or PR comments. */
export function renderMarkdown(report: Report): string {
  const icon = { SAFE: "✅", CAUTION: "⚠️", DANGEROUS: "⛔" }[report.verdict];
  const out = [
    `## ${icon} Frisk: ${report.verdict} · ${report.score}/100`,
    "",
    // A fixed word first, so a target like "- x" or "1. x" cannot start a list.
    `Scanned ${md(report.target)} · ${report.scannedFiles} files scanned, ${report.skippedFiles} skipped · ${(report.durationMs / 1000).toFixed(1)} s`,
    "",
  ];
  if (doNotInstall(report.findings)) out.push("> **Do not install:** this repo runs attack code on install.", "");
  if (report.findings.length) {
    out.push("| Severity | Rule | Location | Finding |", "|---|---|---|---|");
    for (const f of report.findings.slice(0, MD_LIMIT)) {
      out.push(`| ${f.severity} | ${f.ruleId} | ${md(f.file)}:${f.line}${f.context === "source" ? "" : ` (${f.context})`} | ${md(f.message)}${aiFor(report, f) ? ` (AI: ${AI_LABEL[aiFor(report, f)!.label]})` : ""} |`);
    }
    if (report.findings.length > MD_LIMIT) out.push("", `…and ${report.findings.length - MD_LIMIT} more (run \`friskr scan --json\` for all).`);
  } else out.push("No findings.");
  if (report.ai) out.push("", `**AI triage** (${md(report.ai.model)}, does not change the score): ${md(report.ai.summary)}`);
  if (report.notes.length) out.push("", ...report.notes.map((n) => `- Note: ${md(n)}`));
  if (report.patches.length && !doNotInstall(report.findings)) {
    out.push("", `${report.patches.length} patch(es) available: \`friskr scan . --patch > fixes.diff\`, then \`git apply fixes.diff\`.`);
  }
  return out.join("\n");
}
