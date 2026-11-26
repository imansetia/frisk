import type { Rule } from "../../types.js";
import { finding, snippet } from "../util.js";
import { get, isWorkflow, lineOfNode, steps, text, triggers, yamlDoc } from "./workflow.js";

// Refs that point at the pull request's own (untrusted) code.
const PR_HEAD =
  /github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|refs\/pull\/.*\/(head|merge)|github\.event\.workflow_run\.head_(sha|branch)|github\.event\.number|pull_request\.number/;
const RUN_CHECKOUT = /\bgh\s+pr\s+checkout\b|\bgit\s+(fetch|checkout|pull)\b[^\n]*(pull\/|github\.head_ref|pull_request\.head|workflow_run\.head)/;

export const prtCheckout: Rule = {
  id: "M3-PRT-CHECKOUT",
  module: "actions",
  severity: "critical",
  appliesTo: isWorkflow,
  detect(file) {
    const doc = yamlDoc(file);
    // pull_request_target and workflow_run run with secrets and a write token, even for pull requests from forks.
    if (!doc || !triggers(doc).some((t) => t === "pull_request_target" || t === "workflow_run")) return [];
    return steps(doc).flatMap(({ node, jobId }) => {
      const uses = text(get(node, "uses"));
      const ref = get(get(node, "with"), "ref");
      if (/^actions\/checkout@/.test(uses) && PR_HEAD.test(text(ref))) {
        return [finding(this, file, lineOfNode(file, ref), `${jobId}: ref: ${text(ref)}`,
          "A privileged pull_request_target/workflow_run job checks out the pull request's code; running it gives forks your secrets.")];
      }
      const run = get(node, "run");
      if (RUN_CHECKOUT.test(text(run))) {
        return [finding(this, file, lineOfNode(file, run), `${jobId}: ${snippet(text(run).split("\n").find((l) => RUN_CHECKOUT.test(l)) ?? "")}`,
          "A privileged pull_request_target/workflow_run job checks out the pull request's code with git or gh.")];
      }
      return [];
    });
  },
};
