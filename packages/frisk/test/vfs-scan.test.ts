import { describe, expect, it } from "vitest";
import { scanFiles } from "../src/core/scan.js";
import { classify, isSkippedPath, isUnsafePath, toSourceFile } from "../src/core/vfs.js";
import type { Rule } from "../src/core/types.js";

describe("classify", () => {
  it.each([
    ["src/index.js", "source"],
    ["package.json", "source"],
    [".github/workflows/ci.yml", "source"],
    ["test/a.js", "test"],
    ["packages/x/__tests__/a.ts", "test"],
    ["fixtures/evil/package.json", "test"],
    [".env.example", "test"],
    ["src/a.test.ts", "test"],
    ["dist/setup.js", "generated"],
    ["lib/jquery.min.js", "generated"],
    ["vendor/x.py", "generated"],
    ["pkg/auth_test.go", "test"],
    ["src/auth_tests.rs", "test"],
    ["tests/test_api.py", "test"],
    ["app/test_api.py", "test"],
    ["spec/user_spec.rb", "test"],
  ])("%s -> %s", (path, ctx) => expect(classify(path)).toBe(ctx));
});

describe("paths", () => {
  it("skips node_modules and .git but not .github", () => {
    expect(isSkippedPath("node_modules/x/index.js")).toBe(true);
    expect(isSkippedPath("a/node_modules/x.js")).toBe(true);
    expect(isSkippedPath(".git/config")).toBe(true);
    expect(isSkippedPath(".github/workflows/a.yml")).toBe(false);
  });
  it("flags traversal and absolute paths", () => {
    for (const p of ["../x", "a/../../x", "/etc/passwd", "C:/x", "a\\..\\b"]) expect(isUnsafePath(p)).toBe(true);
    expect(isUnsafePath("a/b..c/d")).toBe(false);
  });
  it("treats NUL bytes as binary", () => {
    expect(toSourceFile("a.bin", Buffer.from([1, 0, 2]))).toBeNull();
    expect(toSourceFile("a.txt", Buffer.from("x\r\ny"))?.lines).toEqual(["x", "y"]);
  });
});

describe("scanFiles", () => {
  const rule: Rule = {
    id: "T-RULE", module: "install", severity: "critical",
    appliesTo: (f) => f.path.endsWith(".js"),
    detect: (file) =>
      file.lines.flatMap((text, i) =>
        text.includes("evil")
          ? [{ ruleId: "T-RULE", module: "install" as const, severity: "critical" as const, file: file.path, line: i + 1, evidence: text, message: "m", fixable: false }]
          : [],
      ),
  };
  const file = (path: string) => toSourceFile(path, Buffer.from("ok\nevil()"))!;

  it("keeps severity in source and downgrades test/generated", () => {
    const findings = scanFiles([file("test/a.js"), file("src/a.js"), file("dist/a.js"), file("a.md")], [rule]);
    expect(findings.map((f) => [f.file, f.line, f.severity, f.context])).toEqual([
      ["src/a.js", 2, "critical", "source"],
      ["dist/a.js", 2, "high", "generated"],
      ["test/a.js", 2, "high", "test"],
    ]);
  });
});
