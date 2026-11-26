#!/usr/bin/env node
import { parseArgs } from "node:util";
import { RULES, resolveOnline, scan } from "../core/index.js";
import { clean, render } from "./render.js";

const HELP = `Usage: friskr scan <github-url | folder> [options]

Options:
  --json              Print the report as JSON
  --fail-under <n>    Exit 1 if the score is below n (DANGEROUS always exits 1)
  --patch             Print fixes as a unified diff (pins MCP packages via npm/PyPI and actions via GitHub)
  --offline           No network beyond downloading the repo: skips the OSV vulnerability check and pin lookups
  -h, --help          Show this help

Exit codes: 0 ok, 1 failed threshold or DANGEROUS, 2 error`;

async function main(): Promise<number> {
  const { positionals, values } = parseArgs({
    allowPositionals: true,
    options: {
      json: { type: "boolean" },
      "fail-under": { type: "string" },
      patch: { type: "boolean" },
      offline: { type: "boolean" },
      help: { type: "boolean", short: "h" },
    },
  });
  const [command, target] = positionals;
  if (values.help || command !== "scan" || !target || positionals.length > 2) {
    console.log(HELP);
    return values.help ? 0 : 2;
  }
  const raw = values["fail-under"];
  const failUnder = raw === undefined ? 0 : raw.trim() === "" ? NaN : Number(raw);
  if (!Number.isFinite(failUnder) || failUnder < 0 || failUnder > 100) throw new Error("--fail-under must be 0-100");

  const report = await scan(target, RULES, {
    resolveVersions: values.patch && !values.offline ? resolveOnline : undefined,
    osv: values.offline ? null : undefined,
  });
  if (values.json) console.log(JSON.stringify(report, null, 2));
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
