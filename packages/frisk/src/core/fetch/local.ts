import { readdir, readFile, readlink, realpath, stat } from "node:fs/promises";
import { join, relative, sep } from "node:path";
import { LIMITS, type Limits, type Link, addLinkedFiles, isLinkChecked, isSkippedPath, toSourceFile } from "../vfs.js";
import type { Loaded, SourceFile } from "../types.js";

/**
 * Reads a local folder. Symlinks are never followed out of it; node_modules and .git are not entered. A sensitive
 * file that is a symlink to a file inside the folder is checked through that file (see addLinkedFiles).
 */
export async function readLocal(root: string, limits: Limits = LIMITS): Promise<Loaded> {
  if (!(await stat(root)).isDirectory()) throw new Error(`Not a directory: ${root}`);
  const files: SourceFile[] = [];
  const oversized: string[] = [];
  const links: Link[] = [];
  const realRoot = await realpath(root);
  let skipped = 0;
  let total = 0;

  /** The link's target relative to the folder, or the raw target text when it resolves outside or nowhere. */
  async function linkTarget(abs: string): Promise<string> {
    const real = await realpath(abs).catch(() => null);
    const rel = real && relative(realRoot, real);
    return rel && !rel.startsWith("..") && !/^[a-zA-Z]:|^[\\/]/.test(rel) ? rel.split(sep).join("/") : await readlink(abs).catch(() => "?");
  }

  async function walk(dir: string, rel: string): Promise<void> {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const path = rel ? `${rel}/${entry.name}` : entry.name;
      const abs = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!isSkippedPath(`${path}/`)) await walk(abs, path);
        continue;
      }
      // Dirent uses lstat semantics, so links and junctions land here. All are resolved after the walk (a folder link of
      // any name can hold checked files); only checked ones stop counting as skipped.
      if (entry.isSymbolicLink()) {
        links.push({ path, target: await linkTarget(abs) });
        if (!isLinkChecked(path)) skipped++;
        continue;
      }
      if (!entry.isFile()) {
        skipped++;
        continue;
      }
      const { size } = await stat(abs);
      if (size > limits.maxFileBytes) {
        skipped++;
        oversized.push(path);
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
  const notes = addLinkedFiles(files, links, limits);
  return { files, skipped: skipped + notes.length, oversized, notes };
}
