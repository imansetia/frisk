import { isMap } from "yaml";
import type { Rule } from "../../types.js";
import { finding, snippet } from "../util.js";
import { PRIVILEGED, get, isWorkflow, lineOfNode, steps, text, triggers, yamlDoc } from "./workflow.js";

// Refs and repos that point at the pull request's own (untrusted) code.
const PR_HEAD =
  /github\.event\.pull_request\.(head\.(sha|ref|repo\.full_name|repo\.clone_url)|merge_commit_sha|number)|github\.head_ref|refs\/pull\/|github\.event\.workflow_run\.head_(sha|branch|repository)|github\.event\.(number|issue\.number)/;
// Commands that put PR code into the working tree, where a later step can run it. `git fetch`, `git show` and
// `git merge-base` only read objects and are safe (modelcontextprotocol/servers relies on exactly that).
const GIT_CHECKOUT = /\bgh\s+pr\s+checkout\b|\bgit\s+(checkout|switch|pull|merge|worktree\s+add|reset\s+--hard)(?![\w-])/;

/** Env var names (workflow, job, step) whose values point at PR code, e.g. PR_SHA: ${{ …head.sha }}. */
function prEnvNames(maps: unknown[]): string[] {
  return maps.flatMap((m) => (isMap(m) ? m.items.filter((p) => PR_HEAD.test(text(p.value))).map((p) => text(p.key)) : []));
}

export const prtCheckout: Rule = {
  id: "M3-PRT-CHECKOUT",
  module: "actions",
  severity: "critical",
  appliesTo: isWorkflow,
  detect(file) {
    const doc = yamlDoc(file);
    // These triggers run with secrets and a write token, even when a fork's pull request or comment starts them.
    if (!doc || !triggers(doc).some((t) => PRIVILEGED.has(t))) return [];
    return steps(doc).flatMap(({ node, job, jobId }) => {
      const uses = text(get(node, "uses"));
      const w = get(node, "with");
      if (/^actions\/checkout@/i.test(uses)) {
        const target = [get(w, "ref"), get(w, "repository")].find((v) => PR_HEAD.test(text(v)));
        if (target) {
          return [finding(this, file, lineOfNode(file, target), `${jobId}: ${text(target)}`,
            "A privileged workflow (pull_request_target, workflow_run or issue_comment) checks out the pull request's code; running it gives forks your secrets.")];
        }
      }
      const run = get(node, "run");
      const script = text(run);
      if (!GIT_CHECKOUT.test(script)) return [];
      const envs = prEnvNames([get(doc.contents, "env"), job && get(job, "env"), get(node, "env")]);
      const viaEnv = envs.some((name) => new RegExp(`\\$\\{?${name}\\b|\\$env:${name}\\b`).test(script));
      if (!PR_HEAD.test(script) && !viaEnv && !/\bgh\s+pr\s+checkout\b/.test(script)) return [];
      const line = script.split("\n").find((l) => GIT_CHECKOUT.test(l)) ?? "";
      return [finding(this, file, lineOfNode(file, run), `${jobId}: ${snippet(line)}`,
        "A privileged workflow checks out the pull request's code with git or gh.")];
    });
  },
};
