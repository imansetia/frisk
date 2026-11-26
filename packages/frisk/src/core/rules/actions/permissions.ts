import { isScalar } from "yaml";
import type { Edit, Rule, SourceFile } from "../../types.js";
import { codeText, finding } from "../util.js";
import { get, isWorkflow, jobs, lineOfNode, pair, yamlDoc } from "./workflow.js";

// A repository secret, by name or by index, or all of them handed to a reusable workflow.
const USES_SECRETS = /\$\{\{[^}]*\bsecrets(\.(?!GITHUB_TOKEN\b)\w+|\[)|^\s*secrets:\s*inherit\b/m;

/** `permissions: write-all` at workflow or job level, as [scalar node, label]. */
function writeAll(file: SourceFile) {
  const doc = yamlDoc(file);
  if (!doc) return [];
  const spots = [{ node: get(doc.contents, "permissions"), where: "workflow" }, ...jobs(doc).map(([id, job]) => ({ node: get(job, "permissions"), where: `job ${id}` }))];
  return spots.filter((s) => isScalar(s.node) && s.node.value === "write-all");
}

/** True when neither the workflow nor every job sets permissions, and the workflow uses repository secrets. */
function missingPermissions(file: SourceFile): boolean {
  const doc = yamlDoc(file);
  // Comments are blanked first: a commented-out `# token: ${{ secrets.X }}` uses nothing.
  if (!doc || get(doc.contents, "permissions") !== undefined || !USES_SECRETS.test(codeText(file))) return false;
  return jobs(doc).some(([, job]) => get(job, "permissions") === undefined);
}

export const writeAllPermissions: Rule = {
  id: "M3-WRITE-ALL",
  module: "actions",
  severity: "medium",
  appliesTo: isWorkflow,
  detect(file) {
    return writeAll(file).map((s) =>
      finding(this, file, lineOfNode(file, s.node), `${s.where}: permissions: write-all`,
        "The GITHUB_TOKEN can write to everything in the repo; any compromised step can push code or releases."),
    );
  },
  fix(file) {
    return writeAll(file).map((s) => {
      const range = (s.node as { range: [number, number, number] }).range;
      return { start: range[0], end: range[1], text: "{ contents: read }" };
    });
  },
};

export const noPermissions: Rule = {
  id: "M3-NO-PERMISSIONS",
  module: "actions",
  // Low and counted once per repo (decision 26 Nov): the block inherits the repo default, which is read-only on
  // repos created since 2023 and write on older ones. Worth knowing, not alarming.
  severity: "low",
  appliesTo: isWorkflow,
  detect(file) {
    return missingPermissions(file)
      ? [finding(this, file, lineOfNode(file, pair(yamlDoc(file)!.contents, "jobs")?.key), "no permissions block",
          "This workflow uses secrets but sets no permissions, so its token gets the repository default (write on older repos).")]
      : [];
  },
  fix(file) {
    const edits: Edit[] = [];
    const jobsKey = missingPermissions(file) ? (pair(yamlDoc(file)!.contents, "jobs")?.key as { range?: [number, number, number] } | undefined) : undefined;
    if (jobsKey?.range) {
      const at = file.text.lastIndexOf("\n", jobsKey.range[0] - 1) + 1;
      edits.push({ start: at, end: at, text: "permissions:\n  contents: read # widen per job if a step needs to write\n\n" });
    }
    return edits;
  },
};
