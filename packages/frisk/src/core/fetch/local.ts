import { readdir, readFile, stat } from "node:fs/promises";
import { join } from "node:path";
import { LIMITS, type Limits, isSensitivePath, isSkippedPath, toSourceFile } from "../vfs.js";
import type { Loaded, SourceFile } from "../types.js";

/** Reads a local folder. Symlinks are never followed; node_modules and .git are not entered. */
export async function readLocal(root: string, limits: Limits = LIMITS): Promise<Loaded> {
  if (!(await stat(root)).isDirectory()) throw new Error(`Not a directory: ${root}`);
  const files: SourceFile[] = [];
  const oversized: string[] = [];
  let skipped = 0;
  let total = 0;

  async function walk(dir: string, rel: string): Promise<void> {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const path = rel ? `${rel}/${entry.name}` : entry.name;
      const abs = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!isSkippedPath(`${path}/`)) await walk(abs, path);
        continue;
      }
      // Dirent uses lstat semantics, so symlinks land here and are skipped.
      if (!entry.isFile()) {
        skipped++;
        continue;
      }
      const { size } = await stat(abs);
      if (size > limits.maxFileBytes) {
        skipped++;
        if (isSensitivePath(path)) oversized.push(path);
        continue;
      }
      if (files.length >= limits.maxFiles) throw new Error(`Folder has more than ${limits.maxFiles} files`);
      total += size;
      if (total > limits.maxTotalBytes) throw new Error("Folder is larger than the size limit");
      const file = toSourceFile(path, await readFile(abs));
      if (file) files.push(file);
      else skipped++;
    }
  }

  await walk(root, "");
  return { files, skipped, oversized };
}
