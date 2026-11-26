import { type Scalar, isScalar } from "yaml";
import type { Rule, SourceFile } from "../../types.js";
import { finding } from "../util.js";
import { get, isWorkflowOrAction, jobs, lineOfNode, steps, yamlDoc } from "./workflow.js";

const SHA = /^[0-9a-f]{40}$/;
// owner/repo[/path]@ref; local actions (./x) and docker:// images are other matters.
const ACTION = /^([\w.-]+)\/([\w.-]+)((?:\/[^@\s]*)?)@([^\s#]+)$/;

/** Every `uses:` of a step or reusable-workflow job whose ref is a tag or branch, not a commit SHA. */
function unpinned(file: SourceFile) {
  const doc = yamlDoc(file);
  if (!doc) return [];
  const nodes = [...steps(doc).map((s) => get(s.node, "uses")), ...jobs(doc).map(([, job]) => get(job, "uses"))];
  return nodes.flatMap((node) => {
    if (!isScalar(node) || typeof node.value !== "string") return [];
    const m = ACTION.exec(node.value.trim());
    return m && !SHA.test(m[4]) ? [{ node: node as Scalar, owner: m[1], repo: m[2], path: m[3], ref: m[4] }] : [];
  });
}

export const unpinnedAction: Rule = {
  id: "M3-UNPINNED-ACTION",
  module: "actions",
  // Low by decision (26 Nov): most popular repos pin to tags, and this is hygiene, not an attack. A moved tag
  // still runs new code with this job's token, so it is reported and patched.
  severity: "low",
  appliesTo: isWorkflowOrAction,
  detect(file) {
    return unpinned(file).map((u) =>
      finding(this, file, lineOfNode(file, u.node), `${u.owner}/${u.repo}${u.path}@${u.ref}`,
        `${u.owner}/${u.repo} is used by tag or branch "${u.ref}"; whoever controls that repo can change what runs here. Pin it to a commit SHA.`),
    );
  },
  lookups: (file) => unpinned(file).map((u) => ({ registry: "github" as const, name: `${u.owner}/${u.repo}@${u.ref}` })),
  fix(file, ctx) {
    return unpinned(file).flatMap((u) => {
      const sha = ctx.versions.get(`github:${u.owner}/${u.repo}@${u.ref}`);
      const range = u.node.range;
      if (!sha || !range) return [];
      // Keep the tag as a comment so humans (and Dependabot) still know the version, but only when nothing else
      // follows on the line: in flow style (`[{ uses: x@v4, name: y }]`) a comment would swallow the rest.
      const eol = file.text.indexOf("\n", range[1]);
      const tail = file.text.slice(range[1], eol === -1 ? undefined : eol).replace(/\r$/, "");
      const comment = tail.trim() === "" ? ` # ${u.ref}` : "";
      return [{ start: range[0], end: range[1], text: `${u.owner}/${u.repo}${u.path}@${sha}${comment}` }];
    });
  },
};

