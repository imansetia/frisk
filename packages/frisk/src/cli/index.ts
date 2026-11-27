#!/usr/bin/env node
import { parseArgs } from "node:util";
import { DEFAULT_GEMINI_MODEL, RULES, geminiProvider, resolveOnline, scan } from "../core/index.js";
import { clean, render, renderMarkdown } from "./render.js";
import { serve } from "./serve.js";

const HELP = `Usage: friskr scan <github-url | folder> [options]
       friskr serve [--port <n>] [--offline]

Scan options:
  --json              Print the report as JSON (patch diffs only together with --patch)
  --markdown          Print a Markdown summary (for CI job summaries and PR comments)
  --fail-under <n>    Exit 1 if the score is below n (DANGEROUS always exits 1)
  --patch             Print fixes as a unified diff (pins MCP packages via npm/PyPI and actions via GitHub)
  --offline           No network beyond downloading the repo: skips the OSV vulnerability check and pin lookups
  --ai                AI triage with Gemini (needs GEMINI_API_KEY; model: FRISK_AI_MODEL, default ${DEFAULT_GEMINI_MODEL}).
                      Sends the masked lines around up to 30 findings. Never changes the score or verdict
  -h, --help          Show this help

serve opens a local web UI on 127.0.0.1 (default port 4873). Nothing leaves this machine except the repo
download and the OSV lookup.

Exit codes: 0 ok, 1 failed threshold or DANGEROUS, 2 error`;

async function main(): Promise<number> {
  const { positionals, values } = parseArgs({
    allowPositionals: true,
    options: {
      json: { type: "boolean" },
      markdown: { type: "boolean" },
      "fail-under": { type: "string" },
      patch: { type: "boolean" },
      offline: { type: "boolean" },
      ai: { type: "boolean" },
      port: { type: "string" },
      help: { type: "boolean", short: "h" },
    },
  });
  const [command, target] = positionals;

  if (command === "serve" && !values.help && positionals.length === 1) {
    const port = values.port === undefined ? 4873 : values.port.trim() === "" ? NaN : Number(values.port);
    if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("--port must be 0-65535");
    const { url } = await serve({ port, offline: Boolean(values.offline) });
    console.log(`Frisk is running at ${url}  (Ctrl+C to stop)`);
    return 0;
  }

  if (values.help || command !== "scan" || !target || positionals.length > 2) {
    console.log(HELP);
    return values.help ? 0 : 2;
  }
  const raw = values["fail-under"];
  const failUnder = raw === undefined ? 0 : raw.trim() === "" ? NaN : Number(raw);
  if (!Number.isFinite(failUnder) || failUnder < 0 || failUnder > 100) throw new Error("--fail-under must be 0-100");
  const key = process.env.GEMINI_API_KEY?.trim();
  if (values.ai && values.offline) throw new Error("--ai sends code snippets to Gemini and cannot be combined with --offline");
  if (values.ai && !key) throw new Error("--ai needs the GEMINI_API_KEY environment variable");

  const report = await scan(target, RULES, {
    resolveVersions: values.patch && !values.offline ? resolveOnline : undefined,
    osv: values.offline ? null : undefined,
    ai: values.ai && key ? geminiProvider(key, process.env.FRISK_AI_MODEL?.trim() || DEFAULT_GEMINI_MODEL) : undefined,
  });
  // A diff repeats the lines it changes, secrets included, so JSON carries diffs only when --patch asks for them.
  const json = values.patch ? report : { ...report, patches: report.patches.map(({ diff: _, ...p }) => p) };
  if (values.json) console.log(JSON.stringify(json, null, 2));
  else if (values.markdown) console.log(renderMarkdown(report));
  else if (values.patch) {
    // Raw diff on stdout so it can be redirected to a file; the summary goes to stderr.
    process.stdout.write(report.patches.map((p) => p.diff).join(""));
    console.error(`friskr: ${report.patches.length} patch(es), verdict ${report.verdict} ${report.score}/100`);
  } else console.log(render(report));
  return report.verdict === "DANGEROUS" || report.score < failUnder ? 1 : 0;
}

main().then(
  (code) => (process.exitCode = code),
  (err: unknown) => {
    console.error(`friskr: ${clean(err instanceof Error ? err.message : String(err))}`);
    process.exitCode = 2;
  },
);
