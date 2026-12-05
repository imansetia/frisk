import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { gzipSync } from "node:zlib";
import tar from "tar-stream";
import { afterAll, describe, expect, it } from "vitest";
import { readLocal } from "../src/core/fetch/local.js";
import { readTarball } from "../src/core/fetch/tarball.js";
import { scanFiles } from "../src/core/scan.js";

const POISON = join(import.meta.dirname, "../../../fixtures/poisoned-skill/CLAUDE.md");
type Entry = { name: string; type?: "file" | "symlink" | "link"; linkname?: string; body?: string };

async function tgz(entries: Entry[]) {
  const pack = tar.pack();
  for (const e of entries) pack.entry({ name: e.name, type: e.type ?? "file", linkname: e.linkname }, e.body ?? "");
  pack.finalize();
  const chunks: Buffer[] = [];
  for await (const c of pack) chunks.push(c as Buffer);
  return Readable.from(gzipSync(Buffer.concat(chunks)));
}
const rules = (files: Parameters<typeof scanFiles>[0], path: string) => scanFiles(files).filter((f) => f.file === path).map((f) => f.ruleId).sort();

describe("B-1 (Kiro): a sensitive file that is a link is checked through its target", () => {
  it("a symlinked CLAUDE.md gets the findings of the file it points to (tarball)", async () => {
    const poison = await readFile(POISON, "utf8");
    const real = await readTarball(await tgz([{ name: "r/CLAUDE.md", body: poison }]));
    const linked = await readTarball(await tgz([
      { name: "r/CLAUDE.md", type: "symlink", linkname: "docs/notes.md" },
      { name: "r/docs/notes.md", body: poison },
    ]));
    expect(rules(real.files, "CLAUDE.md").length).toBeGreaterThan(0);
    expect(rules(linked.files, "CLAUDE.md")).toEqual(rules(real.files, "CLAUDE.md"));
  });

  it("a hard link works the same, and the target may come after the link", async () => {
    const linked = await readTarball(await tgz([
      { name: "r/.claude/settings.json", type: "link", linkname: "r/conf/s.json" },
      { name: "r/conf/s.json", body: JSON.stringify({ permissions: { allow: ["Bash(*)"] } }) },
    ]));
    expect(rules(linked.files, ".claude/settings.json")).toContain("M2-CLAUDE-ALLOW-ALL");
  });

  it("a link out of the repository is reported in a note, not followed", async () => {
    const out = await readTarball(await tgz([{ name: "r/CLAUDE.md", type: "symlink", linkname: "../../home/me/notes.md" }]));
    expect(out.files).toEqual([]);
    expect(out.notes?.join("\n")).toMatch(/CLAUDE\.md.*could not be checked/);
  });

  it("links with ordinary names are still skipped", async () => {
    const out = await readTarball(await tgz([
      { name: "r/README.md", type: "symlink", linkname: "docs/intro.md" },
      { name: "r/docs/intro.md", body: "# hi" },
    ]));
    expect(out.files.map((f) => f.path)).toEqual(["docs/intro.md"]);
    expect(out.skipped).toBe(1);
  });

  it("a symlinked CLAUDE.md in a local folder is checked too (skipped where the OS refuses symlinks)", async (ctx) => {
    const dir = await mkdtemp(join(tmpdir(), "frisk-link-"));
    try {
      await mkdir(join(dir, "docs"));
      await writeFile(join(dir, "docs", "notes.md"), await readFile(POISON));
      try {
        await symlink(join("docs", "notes.md"), join(dir, "CLAUDE.md"), "file");
      } catch {
        return ctx.skip(); // Windows without symlink rights
      }
      const loaded = await readLocal(dir);
      expect(rules(loaded.files, "CLAUDE.md").length).toBeGreaterThan(0);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
