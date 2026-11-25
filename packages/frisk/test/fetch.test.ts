import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { gzipSync } from "node:zlib";
import tar from "tar-stream";
import { afterAll, describe, expect, it } from "vitest";
import { readLocal } from "../src/core/fetch/local.js";
import { parseGitHubUrl, readTarball } from "../src/core/fetch/tarball.js";
import { LIMITS } from "../src/core/vfs.js";

describe("parseGitHubUrl", () => {
  it.each([
    ["https://github.com/a/b", { owner: "a", repo: "b", ref: "HEAD" }],
    ["github.com/a/b.git", { owner: "a", repo: "b", ref: "HEAD" }],
    ["https://github.com/a/b.js/", { owner: "a", repo: "b.js", ref: "HEAD" }],
    ["https://github.com/a/b#v1.2.0", { owner: "a", repo: "b", ref: "v1.2.0" }],
    ["https://github.com/a/b/tree/feat/x", { owner: "a", repo: "b", ref: "feat/x" }],
  ])("%s", (url, expected) => expect(parseGitHubUrl(url)).toEqual(expected));
  it.each([".", "./repo", "https://gitlab.com/a/b", "https://github.com/a", "https://github.com/a/b/issues/1"])(
    "rejects %s",
    (url) => expect(parseGitHubUrl(url)).toBeNull(),
  );
});

type Entry = { name: string; body?: string | Buffer; type?: "file" | "symlink" | "directory"; linkname?: string };

async function tarGz(entries: Entry[]): Promise<Buffer> {
  const pack = tar.pack();
  for (const e of entries) pack.entry({ name: e.name, type: e.type ?? "file", linkname: e.linkname }, e.body ?? "");
  pack.finalize();
  const chunks: Buffer[] = [];
  for await (const c of pack) chunks.push(c as Buffer);
  return gzipSync(Buffer.concat(chunks));
}

describe("readTarball", () => {
  it("strips the top folder and skips unsafe, symlinked, binary, oversized and node_modules entries", async () => {
    const archive = await tarGz([
      { name: "owner-repo-abc123/", type: "directory" },
      { name: "owner-repo-abc123/package.json", body: '{"name":"x"}' },
      { name: "owner-repo-abc123/src/a.js", body: "a\nb" },
      { name: "owner-repo-abc123/../../evil.js", body: "x" },
      { name: "owner-repo-abc123/link", type: "symlink", linkname: "/etc/passwd" },
      { name: "owner-repo-abc123/img.png", body: Buffer.from([0x89, 0, 1]) },
      { name: "owner-repo-abc123/big.txt", body: "x".repeat(LIMITS.maxFileBytes + 1) },
      { name: "owner-repo-abc123/node_modules/x/index.js", body: "x" },
    ]);
    const { files, skipped } = await readTarball(Readable.from(archive));
    expect(files.map((f) => f.path).sort()).toEqual(["package.json", "src/a.js"]);
    expect(files.find((f) => f.path === "src/a.js")?.lines).toEqual(["a", "b"]);
    expect(skipped).toBe(5);
  });

  it("enforces the compressed and expanded size limits", async () => {
    const archive = await tarGz([{ name: "r/a.txt", body: "y".repeat(5000) }]);
    await expect(readTarball(Readable.from(archive), { ...LIMITS, maxArchiveBytes: 10 })).rejects.toThrow(/download limit/);
    await expect(readTarball(Readable.from(archive), { ...LIMITS, maxTotalBytes: 100 })).rejects.toThrow(/expands/);
  });

  it("enforces the file count limit", async () => {
    const archive = await tarGz(["a", "b", "c"].map((n) => ({ name: `r/${n}.txt`, body: n })));
    await expect(readTarball(Readable.from(archive), { ...LIMITS, maxFiles: 2 })).rejects.toThrow(/more than 2/);
  });

  it("rejects corrupt archives", async () => {
    await expect(readTarball(Readable.from(Buffer.from("not a tarball")))).rejects.toThrow();
  });
});

describe("readLocal", async () => {
  const root = await mkdtemp(join(tmpdir(), "frisk-"));
  afterAll(() => rm(root, { recursive: true, force: true }));

  it("reads files recursively, never entering node_modules/.git or following symlinks", async () => {
    await mkdir(join(root, "src/deep"), { recursive: true });
    await mkdir(join(root, "node_modules/x"), { recursive: true });
    await mkdir(join(root, ".git"), { recursive: true });
    await writeFile(join(root, "package.json"), "{}");
    await writeFile(join(root, "src/deep/a.js"), "a");
    await writeFile(join(root, "node_modules/x/i.js"), "x");
    await writeFile(join(root, ".git/config"), "x");
    await writeFile(join(root, "bin.dat"), Buffer.from([0, 1]));
    let linked = true;
    try {
      await symlink(join(root, "package.json"), join(root, "link.json"), "file");
    } catch {
      linked = false; // Windows without Developer Mode cannot create symlinks
    }
    const { files, skipped } = await readLocal(root);
    expect(files.map((f) => f.path).sort()).toEqual(["package.json", "src/deep/a.js"]);
    expect(skipped).toBe(linked ? 2 : 1);
  });

  it("rejects a non-directory target", async () => {
    await expect(readLocal(join(root, "package.json"))).rejects.toThrow(/Not a directory/);
  });
});
