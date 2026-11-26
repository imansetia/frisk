import { describe, expect, it } from "vitest";
import { parseDocument } from "yaml";
import { buildPatches } from "../src/core/patch/index.js";
import { noPermissions, writeAllPermissions } from "../src/core/rules/actions/permissions.js";
import { prtCheckout } from "../src/core/rules/actions/prt-checkout.js";
import { scriptInjection } from "../src/core/rules/actions/script-injection.js";
import { RULES } from "../src/core/rules/index.js";
import { secrets } from "../src/core/rules/secrets.js";
import { scanFiles } from "../src/core/scan.js";
import type { Rule } from "../src/core/types.js";
import { toSourceFile } from "../src/core/vfs.js";

const file = (path: string, text: string) => toSourceFile(path, Buffer.from(text))!;
const WF = ".github/workflows/ci.yml";
const run = (rule: Rule, text: string, path = WF) => {
  const f = file(path, text);
  return rule.appliesTo(f) ? rule.detect(f) : [];
};
const patchedText = async (text: string, resolve?: (r: string, n: string) => Promise<string | null>) => {
  const files = [file(WF, text)];
  const [p] = await buildPatches(files, scanFiles(files), RULES, resolve as never);
  if (!p) return null;
  // Apply the unified diff by hand: replace removed lines with added ones, hunk by hunk.
  const lines = text.split("\n");
  for (const hunk of p.diff.split(/^@@ /m).slice(1).reverse()) {
    const start = Number(/^-(\d+)/.exec(hunk)![1]) - 1;
    const body = hunk.split("\n").slice(1).filter((l) => /^[ +-]/.test(l) && !/^(\+\+\+|---)/.test(l));
    const old = body.filter((l) => !l.startsWith("+")).length;
    lines.splice(start, old, ...body.filter((l) => !l.startsWith("-")).map((l) => l.slice(1)));
  }
  return lines.join("\n");
};
const validYaml = (text: string) => parseDocument(text).errors.length === 0;
const token = (...parts: string[]) => parts.join("");
const GH = token("gh", "p_", "Zq8LmW3xR7tK2pVn9cYb", "4HsJ6dFgA1eU5oIw0Tz");

describe("R-43 YAML aliases", () => {
  it("sees through anchors and aliases", () => {
    const text = [
      "x-on: &priv pull_request_target",
      "x-perm: &perm write-all",
      "x-ref: &prref ${{ github.event.pull_request.head.sha }}",
      "x-run: &evilrun echo ${{ github.event.issue.title }}",
      "on: *priv",
      "permissions: *perm",
      "jobs:",
      "  a:",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "        with:",
      "          ref: *prref",
      "      - run: *evilrun",
      "",
    ].join("\n");
    expect(run(prtCheckout, text)).toHaveLength(1);
    expect(run(writeAllPermissions, text)).toHaveLength(1);
    expect(run(scriptInjection, text)).toHaveLength(1);
  });
});

describe("R-44 PR checkout and injection variants", () => {
  const job = (on: string, step: string) => `on: ${on}\njobs:\n  a:\n    steps:\n${step}`;
  it.each([
    ["issue_comment", "      - uses: actions/checkout@v4\n        with:\n          ref: refs/pull/${{ github.event.issue.number }}/head\n"],
    ["issue_comment", "      - run: gh pr checkout ${{ github.event.issue.number }}\n"],
    ["pull_request_target", "      - uses: Actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"],
    ["pull_request_target", "      - uses: actions/checkout@v4\n        with:\n          repository: ${{ github.event.pull_request.head.repo.full_name }}\n"],
    ["pull_request_target", "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.merge_commit_sha }}\n"],
    ["pull_request_target", "      - env:\n          PR_SHA: ${{ github.event.pull_request.head.sha }}\n        run: git fetch origin \"$PR_SHA\" && git checkout FETCH_HEAD\n"],
  ])("flags PR checkout on %s", (on, step) => expect(run(prtCheckout, job(on, step))).toHaveLength(1));
  it.each([
    "      - run: echo ${{ format('{0}', github.event.issue.title) }}\n",
    "      - run: echo ${{ github.event.pull_request['title'] }}\n",
    "      - uses: Actions/github-script@v7\n        with:\n          script: console.log(`${{ github.event.issue.body }}`)\n",
  ])("flags injection %#", (step) => expect(run(scriptInjection, job("issues", step))).toHaveLength(1));
});

describe("R-50 / R-51 patch safety", () => {
  it("leaves single-quoted run scalars and cmd steps alone (no broken YAML)", async () => {
    expect(await patchedText("on: issues\njobs:\n  a:\n    steps:\n      - run: 'echo ${{ github.event.issue.title }}'\n")).toBeNull();
    expect(await patchedText("on: issues\njobs:\n  a:\n    steps:\n      - shell: cmd\n        run: echo ${{ github.event.issue.title }}\n")).toBeNull();
  });
  it("uses $env:NAME on PowerShell (explicit or Windows runner)", async () => {
    const text = "on: issues\njobs:\n  a:\n    runs-on: windows-latest\n    steps:\n      - run: Write-Host \"${{ github.event.issue.title }}\"\n";
    const out = (await patchedText(text))!;
    expect(out).toContain('Write-Host "$env:ISSUE_TITLE"');
    expect(validYaml(out)).toBe(true);
  });
  it("github-script: whole literals become process.env, template literals interpolate, partial strings are skipped", async () => {
    const step = (script: string) => `on: issues\njobs:\n  a:\n    steps:\n      - uses: actions/github-script@v7\n        with:\n          script: |\n            ${script}\n`;
    expect(await patchedText(step('console.log("${{ github.event.issue.title }}")'))).toContain("console.log(process.env.ISSUE_TITLE)");
    expect(await patchedText(step("console.log(`Title: ${{ github.event.issue.title }}`)"))).toContain("console.log(`Title: ${process.env.ISSUE_TITLE}`)");
    expect(await patchedText(step('console.log("Title: ${{ github.event.issue.title }}")'))).toBeNull();
  });
  it("avoids env names already set at job or workflow level", async () => {
    const text = "on: issues\nenv:\n  ISSUE_TITLE: x\njobs:\n  a:\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n";
    expect(await patchedText(text)).toContain("ISSUE_TITLE_2: ${{ github.event.issue.title }}");
  });
  it("does not add a tag comment that would swallow flow-style YAML", async () => {
    const sha = "11bd71901bbe5b1630ceea73d27597364c9af683";
    const out = (await patchedText("on: push\njobs:\n  a:\n    steps: [{ uses: actions/checkout@v4, name: Checkout }]\n", async () => sha))!;
    expect(out).toContain(`[{ uses: actions/checkout@${sha}, name: Checkout }]`);
    expect(validYaml(out)).toBe(true);
  });
});

describe("R-53 / R-55 secrets and permissions", () => {
  it("only test-module braces downgrade Rust secrets, and comments cannot fake one", () => {
    const fake = `// note: #[cfg(test)] lives elsewhere\nconst K: &str = "${GH}";\n`;
    expect(run(secrets, fake, "src/main.rs").map((f) => f.severity)).toEqual(["critical"]);
    const real = `const A: &str = "${GH}";\n#[cfg(test)]\nmod tests {\n  const B: &str = "${GH.replace("Zq8", "Yp7")}";\n}\nconst C: &str = "${GH.replace("Zq8", "Xo6")}";\n`;
    expect(run(secrets, real, "src/lib.rs").map((f) => [f.line, f.severity])).toEqual([[1, "critical"], [4, "high"], [6, "critical"]]);
  });
  it.each([
    ["M3-SECRET-NPM", token("npm_", "Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6")],
    ["M3-SECRET-GITLAB", token("glpat-", "Xy7Kp2Qr9Lm4Tn6Vb1Wz")],
    ["M3-SECRET-HUGGINGFACE", token("hf_", "Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3h")],
  ])("finds %s", (id, t) => expect(run(secrets, `TOKEN=${t}\n`, "deploy.sh").map((f) => f.ruleId)).toEqual([id]));
  it("ignores commented-out secrets and counts secrets: inherit", () => {
    expect(run(noPermissions, "on: push\njobs:\n  a:\n    steps:\n      - run: x\n        # token: ${{ secrets.NPM_TOKEN }}\n")).toEqual([]);
    expect(run(noPermissions, "on: push\njobs:\n  a:\n    uses: org/r/.github/workflows/x.yml@v1\n    secrets: inherit\n")).toHaveLength(1);
  });
});

describe("false positives from real repos (audit #4 fixes)", () => {
  it("fetching PR objects or reading a commit is not a checkout", () => {
    const fetchOnly = "on: pull_request_target\njobs:\n  a:\n    steps:\n      - env:\n          PR_NUMBER: ${{ github.event.pull_request.number }}\n        run: |\n          git fetch origin \"+refs/pull/${PR_NUMBER}/head:refs/remotes/pr/head\"\n          git merge-base HEAD pr/head\n";
    expect(run(prtCheckout, fetchOnly)).toEqual([]);
    const show = "on: workflow_run\njobs:\n  a:\n    steps:\n      - run: git show ${{ github.event.workflow_run.head_sha }} --no-patch\n";
    expect(run(prtCheckout, show)).toEqual([]);
  });
});
