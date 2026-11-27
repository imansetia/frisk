import { generateKeyPairSync } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildPatches } from "../src/core/patch/index.js";
import { noPermissions, writeAllPermissions } from "../src/core/rules/actions/permissions.js";
import { prtCheckout } from "../src/core/rules/actions/prt-checkout.js";
import { scriptInjection } from "../src/core/rules/actions/script-injection.js";
import { unpinnedAction } from "../src/core/rules/actions/unpinned-action.js";
import { RULES } from "../src/core/rules/index.js";
import { secrets } from "../src/core/rules/secrets.js";
import { scan, scanFiles } from "../src/core/scan.js";
import type { Rule } from "../src/core/types.js";
import { toSourceFile } from "../src/core/vfs.js";

const file = (path: string, text: string) => toSourceFile(path, Buffer.from(text))!;
const WF = ".github/workflows/ci.yml";
const run = (rule: Rule, text: string, path = WF) => {
  const f = file(path, text);
  return rule.appliesTo(f) ? rule.detect(f) : [];
};
const patched = async (text: string, path = WF, resolve?: (r: string, n: string) => Promise<string | null>) => {
  const files = [file(path, text)];
  const [p] = await buildPatches(files, scanFiles(files), RULES, resolve as never);
  return p?.diff ?? "";
};
// Assembled at runtime so no token-shaped string sits in the repo (push protection, secret scanners).
const token = (...parts: string[]) => parts.join("");
const GH = token("gh", "p_", "Zq8LmW3xR7tK2pVn9cYb", "4HsJ6dFgA1eU5oIw0Tz");
const AWS = token("AK", "IA", "Q7RZ4MXN2B5KT8VW");
// Base64 key material generated at runtime, so no key-shaped block sits in the repo.
const KEY_BODY = `\n${[0, 1, 2].map((i) => Buffer.from(`frisk-test-key-body-${i}-`.repeat(3)).toString("base64")).join("\n")}\n`;
const OPENAI = token("sk-", "proj-", "Hq3Lx9Pm2Rt7Kv4Nc8Bw", "5Yd1Fz6Gj0Su");

describe("M3-PRT-CHECKOUT", () => {
  const wf = (on: string, ref: string) => `on: ${on}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${ref}\n`;
  it("flags checking out PR code in privileged triggers", () => {
    expect(run(prtCheckout, wf("pull_request_target", "${{ github.event.pull_request.head.sha }}")).map((f) => f.line)).toEqual([8]);
    expect(run(prtCheckout, wf("[workflow_run]", "${{ github.event.workflow_run.head_sha }}"))).toHaveLength(1);
    expect(run(prtCheckout, "on: pull_request_target\njobs:\n  a:\n    steps:\n      - run: gh pr checkout ${{ github.event.number }}\n")).toHaveLength(1);
  });
  it("ignores pull_request (no secrets for forks) and base-branch checkouts", () => {
    expect(run(prtCheckout, wf("pull_request", "${{ github.event.pull_request.head.sha }}"))).toEqual([]);
    expect(run(prtCheckout, wf("pull_request_target", "main"))).toEqual([]);
  });
});

describe("M3-SCRIPT-INJECTION", () => {
  it.each([
    "github.event.issue.title",
    "github.event.comment.body",
    "github.head_ref",
    "github.event.pull_request.head.ref",
    "github.event.head_commit.message",
  ])("flags ${{ %s }} in run", (expr) => {
    expect(run(scriptInjection, `on: issues\njobs:\n  a:\n    steps:\n      - run: echo \${{ ${expr} }}\n`)).toHaveLength(1);
  });
  it("ignores trusted contexts and env indirection", () => {
    const text = "on: push\njobs:\n  a:\n    steps:\n      - run: echo ${{ github.sha }} ${{ secrets.X }}\n      - env:\n          T: ${{ github.event.issue.title }}\n        run: echo \"$T\"\n";
    expect(run(scriptInjection, text)).toEqual([]);
  });
  it("also checks composite actions and github-script", () => {
    expect(run(scriptInjection, "runs:\n  using: composite\n  steps:\n    - run: echo ${{ github.head_ref }}\n      shell: bash\n", "action.yml")).toHaveLength(1);
    expect(run(scriptInjection, "on: issues\njobs:\n  a:\n    steps:\n      - uses: actions/github-script@v7\n        with:\n          script: console.log('${{ github.event.issue.body }}')\n")).toHaveLength(1);
  });
  it("patches by moving the value into env, quoting by context", async () => {
    const text = 'on: issues\njobs:\n  a:\n    steps:\n      - run: |\n          echo "Title: ${{ github.event.issue.title }}"\n          echo ${{ github.event.issue.title }}\n';
    const diff = await patched(text);
    expect(diff).toContain('+          echo "Title: ${ISSUE_TITLE}"');
    expect(diff).toContain('+          echo "$ISSUE_TITLE"');
    expect(diff).toContain("+        env:\n+          ISSUE_TITLE: ${{ github.event.issue.title }}");
  });
  it("adds to an existing env block", async () => {
    const text = "on: issues\njobs:\n  a:\n    steps:\n      - env:\n          A: b\n        run: echo ${{ github.event.issue.body }}\n";
    const diff = await patched(text);
    expect(diff).toContain("+          ISSUE_BODY: ${{ github.event.issue.body }}");
  });
});

describe("M3-WRITE-ALL / M3-NO-PERMISSIONS", () => {
  it("flags write-all (medium) and a missing block on a workflow with secrets (low)", () => {
    expect(run(writeAllPermissions, "on: push\npermissions: write-all\njobs:\n  a:\n    steps: []\n").map((f) => f.severity)).toEqual(["medium"]);
    expect(run(noPermissions, "on: push\njobs:\n  a:\n    steps:\n      - run: x\n        env:\n          T: ${{ secrets.NPM }}\n").map((f) => f.severity)).toEqual(["low"]);
  });
  it("ignores workflows that set permissions or only use GITHUB_TOKEN", () => {
    expect(run(noPermissions, "on: push\npermissions:\n  contents: read\njobs:\n  a:\n    steps:\n      - run: ${{ secrets.NPM }}\n")).toEqual([]);
    expect(run(noPermissions, "on: push\njobs:\n  a:\n    steps:\n      - run: ${{ secrets.GITHUB_TOKEN }}\n")).toEqual([]);
  });
});

describe("M3-UNPINNED-ACTION", () => {
  const sha = "11bd71901bbe5b1630ceea73d27597364c9af683";
  it("flags tags and branches, low severity, not SHAs or local actions", () => {
    const text = `on: push\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: org/act/sub@main\n      - uses: org/x@${sha}\n      - uses: ./local\n  b:\n    uses: org/wf/.github/workflows/r.yml@v1\n`;
    expect(run(unpinnedAction, text).map((f) => [f.evidence, f.severity])).toEqual([
      ["actions/checkout@v4", "low"], ["org/act/sub@main", "low"], ["org/wf/.github/workflows/r.yml@v1", "low"],
    ]);
  });
  it("pins to the SHA the tag resolves to and keeps the tag as a comment", async () => {
    const diff = await patched("on: push\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n", WF, async (r, n) => (r === "github" && n === "actions/checkout@v4" ? sha : null));
    expect(diff).toContain(`+      - uses: actions/checkout@${sha} # v4`);
  });
});

describe("M3-SECRET-*", () => {
  it("flags known token formats, masked, critical in source and high in tests", () => {
    const found = run(secrets, `const a = "${GH}";\nAWS=${AWS}\nkey = "${OPENAI}"\n`, "src/config.js");
    expect(found.map((f) => [f.ruleId, f.line, f.severity])).toEqual([
      ["M3-SECRET-OPENAI", 3, "critical"], ["M3-SECRET-GITHUB", 1, "critical"], ["M3-SECRET-AWS", 2, "critical"],
    ]);
    expect(found.map((f) => f.evidence).join(" ")).not.toContain(GH.slice(6, -3));
    expect(scanFiles([file("test/a.js", `x = "${GH}"`)], [secrets]).map((f) => f.severity)).toEqual(["high"]);
  });
  it("ignores word-salad placeholders and treats Rust #[cfg(test)] modules as tests", () => {
    expect(run(secrets, 'key = "sk-svcacct-fedramp-synthetic-test-key-for-unit-tests"', "src/auth.rs")).toEqual([]);
    const rust = `fn main() {}\n#[cfg(test)]\nmod tests {\n  const K: &str = "${GH}";\n  const P: &str = "-----BEGIN PRIVATE KEY-----${KEY_BODY}";\n}\n`;
    expect(run(secrets, rust, "src/lib.rs").map((f) => [f.ruleId, f.severity])).toEqual([["M3-SECRET-GITHUB", "high"], ["M3-SECRET-PRIVATE-KEY", "medium"]]);
  });
  it("flags private keys as high (medium in test folders)", () => {
    expect(run(secrets, `-----BEGIN OPENSSH PRIVATE KEY-----${KEY_BODY}-----END OPENSSH PRIVATE KEY-----\n`, "deploy_key").map((f) => f.severity)).toEqual(["high"]);
    expect(scanFiles([file("tests/certs/server.key", `-----BEGIN PRIVATE KEY-----${KEY_BODY}`)], [secrets]).map((f) => f.severity)).toEqual(["medium"]);
    // Docs placeholders (upstash/context7) carry no key material.
    expect(run(secrets, "-----BEGIN OPENSSH PRIVATE KEY-----\n...\n-----END OPENSSH PRIVATE KEY-----\n", "docs/setup.mdx")).toEqual([]);
    // R-63: prose or a sentence placeholder after the header is not key material either.
    expect(run(secrets, "Paste your `-----BEGIN PRIVATE KEY-----` block into the settings page and keep the file somewhere safe, never in git.\n", "README.md")).toEqual([]);
    expect(run(secrets, "-----BEGIN RSA PRIVATE KEY-----\n<replace this placeholder with your actual RSA private key from your cloud provider>\n-----END RSA PRIVATE KEY-----\n", "docs/setup.md")).toEqual([]);
    // R-71: a long path or URL later in the docs is not a key body.
    for (const docs of [
      "Paste your `-----BEGIN PRIVATE KEY-----` key into `packages/security/src/handlers/certificates/verifyTlsHandshakeKey.ts`.\n",
      "Look for `-----BEGIN RSA PRIVATE KEY-----` in\ncom/amazonaws/services/secretsmanager/model/GetSecretValueRequestWithLongName\n",
      "See `-----BEGIN PRIVATE KEY-----` docs at https://docs.example.com/Security/Authentication/TlsClientCertificateSetupGuide\n",
    ]) expect(run(secrets, docs, "README.md")).toEqual([]);
    // R-75: a closed code fence or a prose label ends the example, and placeholder bodies are not keys.
    expect(run(secrets, "```\n-----BEGIN PRIVATE KEY-----\n```\nNote: save your key under:\npackages/v2/Authentication/TlsClientCertificateManager/PrivateKeyLoader\n", "README.md")).toEqual([]);
    expect(run(secrets, "-----BEGIN PRIVATE KEY-----\nExampleFakePlaceholderKey1234567890AbCdEfGhIjKlMnOpQrStUvWxYz01234\n-----END PRIVATE KEY-----\n", "docs/k.md")).toEqual([]);
  });
  it("R-72: finds real keys wrapped at any width, escaped, or split across string concatenation", () => {
    const pem = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const [head, ...rest] = pem.trim().split("\n");
    const tail = rest.pop()!;
    const body = rest.join("");
    const wrap = (n: number) => body.match(new RegExp(`.{1,${n}}`, "g"))!;
    const layouts = [
      [head, ...wrap(32), tail].join("\n"),
      [head, ...wrap(36), tail].join("\r\n"),
      JSON.stringify({ key: [head, ...wrap(64), tail].join("\n") }),
      `const k =\n  "${head}\\n" +\n${wrap(32).map((l) => `  "${l}\\n" +`).join("\n")}\n  "${tail}";\n`,
      // R-74: one-line .env value and JS array, Python bytes, PHP "." concatenation, commented-out keys.
      `PRIVATE_KEY="${head} ${wrap(64).join(" ")} ${tail}"\n`,
      `const k = [${[head, ...wrap(64), tail].map((l) => `"${l}"`).join(", ")}];\n`,
      `KEY = (\n    b"${head}\\n"\n${wrap(64).map((l) => `    b"${l}\\n"`).join("\n")}\n    b"${tail}\\n"\n)\n`,
      `$k = "${head}\\n" .\n${wrap(64).map((l) => `  "${l}\\n" .`).join("\n")}\n  "${tail}";\n`,
      [head, ...wrap(64), tail].map((l) => `# ${l}`).join("\n"),
      [head, ...wrap(64), tail].map((l) => `// ${l}`).join("\n"),
    ];
    for (const text of layouts) expect(run(secrets, text, "deploy/key.js").map((f) => f.ruleId)).toEqual(["M3-SECRET-PRIVATE-KEY"]);
  });
  it("R-74: a 64-character Ed25519 key ending in '+' keeps its last character", () => {
    let pem = "";
    // About 1 in 64 keys ends in "+"; generate until one does.
    while (!/\+\n-----END/.test(pem)) pem = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    expect(run(secrets, pem, "deploy/ed25519.pem").map((f) => f.ruleId)).toEqual(["M3-SECRET-PRIVATE-KEY"]);
  });
  it("ignores documentation examples, low-entropy dummies and lockfiles", () => {
    const text = `AKIAIOSFODNN7EXAMPLE\nsk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n${token("gh", "p_", "a".repeat(36))}\n`;
    expect(run(secrets, text, "README.md")).toEqual([]);
    expect(secrets.appliesTo(file("package-lock.json", "{}"))).toBe(false);
  });
});

describe("fixtures", () => {
  const root = join(import.meta.dirname, "../../../fixtures");
  it("vulnerable-workflow trips every workflow rule", async () => {
    const report = await scan(join(root, "vulnerable-workflow"), RULES, { osv: null });
    expect([...new Set(report.findings.map((f) => f.ruleId))].sort()).toEqual(["M3-NO-PERMISSIONS", "M3-PRT-CHECKOUT", "M3-SCRIPT-INJECTION", "M3-UNPINNED-ACTION", "M3-WRITE-ALL"]);
    expect(report.verdict).toBe("DANGEROUS");
  });
  it("clean-lib's safe workflow look-alike raises nothing", async () => {
    const report = await scan(join(root, "clean-lib"), RULES, { osv: null });
    expect(report.findings).toEqual([]);
    expect(report.notes).toEqual(["Dependency vulnerability check skipped (offline)."]);
  });
  it("leaked-secrets (built at test time) is DANGEROUS", async () => {
    const dir = await mkdtemp(join(tmpdir(), "frisk-secrets-"));
    try {
      await writeFile(join(dir, "config.js"), `module.exports = { github: "${GH}", openai: "${OPENAI}" };\n`);
      await writeFile(join(dir, ".env"), `AWS_ACCESS_KEY_ID=${AWS}\n`);
      const report = await scan(dir, RULES, { osv: null });
      expect([...new Set(report.findings.map((f) => f.ruleId))].sort()).toEqual(["M3-SECRET-AWS", "M3-SECRET-GITHUB", "M3-SECRET-OPENAI"]);
      expect(report.verdict).toBe("DANGEROUS");
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
