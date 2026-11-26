import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { scan } from "../src/core/scan.js";
import { LIMITS } from "../src/core/vfs.js";

it("rejects non-GitHub URLs instead of treating them as folders", async () => {
  await expect(scan("https://gitlab.com/a/b")).rejects.toThrow(/Unsupported or invalid URL/);
});

it("turns an oversized manifest into a high finding", async () => {
  const root = await mkdtemp(join(tmpdir(), "frisk-"));
  try {
    await writeFile(join(root, "package.json"), " ".repeat(LIMITS.maxFileBytes + 1));
    const report = await scan(root);
    expect(report.findings.map((f) => [f.ruleId, f.file, f.severity])).toEqual([["CORE-OVERSIZED", "package.json", "high"]]);
    expect(report.verdict).toBe("CAUTION");
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
