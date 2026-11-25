import { styleText } from "node:util";
import type { Report, Severity, Verdict } from "../core/types.js";

const VERDICT_COLOR: Record<Verdict, "green" | "yellow" | "red"> = { SAFE: "green", CAUTION: "yellow", DANGEROUS: "red" };
const SEVERITY_COLOR: Record<Severity, "red" | "magenta" | "yellow" | "gray"> = {
  critical: "red",
  high: "magenta",
  medium: "yellow",
  low: "gray",
};

export function render(report: Report): string {
  const out = [
    "",
    `${styleText("bold", "Frisk")}  ${report.target}${report.ref && report.ref !== "HEAD" ? `@${report.ref}` : ""}`,
    `${styleText(["bold", VERDICT_COLOR[report.verdict]], report.verdict)}  score ${report.score}/100  ` +
      styleText("dim", `${report.scannedFiles} files scanned, ${report.skippedFiles} skipped, ${report.durationMs} ms`),
    "",
  ];
  if (!report.findings.length) out.push(styleText("dim", "No findings."));
  for (const f of report.findings) {
    out.push(
      `  ${styleText(SEVERITY_COLOR[f.severity], f.severity.toUpperCase().padEnd(8))} ${f.ruleId}  ${f.file}:${f.line}` +
        (f.context === "source" ? "" : styleText("dim", ` (${f.context})`)),
      `           ${f.message}`,
      styleText("dim", `           > ${f.evidence}`),
    );
  }
  out.push("");
  return out.join("\n");
}
