import { posix } from "node:path";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import type { ReadableStream as WebReadableStream } from "node:stream/web";
import { createGunzip } from "node:zlib";
import tar from "tar-stream";
import { LIMITS, type Limits, type Link, addLinkedFiles, isLinkChecked, isSkippedPath, isUnsafePath, toSourceFile } from "../vfs.js";
import type { Loaded, SourceFile } from "../types.js";

export interface GitHubTarget {
  owner: string;
  repo: string;
  ref: string;
}

const GITHUB_URL =
  /^(?:https?:\/\/)?(?:www\.)?github\.com\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/tree\/([^#?\s]+?))?\/?(?:\?[^#\s]*)?(?:#(\S+))?$/i;

const DOT_SEGMENT = (s: string) => s === "." || s === "..";
const FETCH_TIMEOUT_MS = 120_000; // a 50 MB archive on a slow link

export function parseGitHubUrl(input: string): GitHubTarget | null {
  const m = input.trim().match(GITHUB_URL);
  if (!m) return null;
  const target = { owner: m[1], repo: m[2], ref: m[4] ?? m[3] ?? "HEAD" };
  // "..", "." or empty segments would let fetch() normalize the URL onto another repo.
  if (DOT_SEGMENT(target.owner) || DOT_SEGMENT(target.repo)) return null;
  if (target.ref.split("/").some((s) => !s || DOT_SEGMENT(s))) return null;
  return target;
}

/** Downloads the repo as one tarball and reads it in memory. Nothing is written to disk or executed. */
export async function fetchGitHub(target: GitHubTarget, limits: Limits = LIMITS): Promise<Loaded> {
  const ref = target.ref.split("/").map(encodeURIComponent).join("/");
  const url = new URL(`https://codeload.github.com/${target.owner}/${target.repo}/tar.gz/${ref}`);
  if (!url.pathname.startsWith(`/${target.owner}/${target.repo}/tar.gz/`)) throw new Error("Invalid GitHub target");
  try {
    // The signal also aborts the body stream, so a stalled transfer cannot hang the scan.
    const res = await fetch(url, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
    if (res.status === 404) throw new Error(`Repository or ref not found: ${target.owner}/${target.repo}@${target.ref}`);
    if (!res.ok || !res.body) throw new Error(`GitHub returned HTTP ${res.status}`);
    if (Number(res.headers.get("content-length")) > limits.maxArchiveBytes) {
      await res.body.cancel();
      throw new Error(`Archive is larger than ${limits.maxArchiveBytes / 1_000_000} MB`);
    }
    return await readTarball(Readable.fromWeb(res.body as WebReadableStream), limits);
  } catch (err) {
    if (err instanceof Error && err.name === "TimeoutError") throw new Error(`Download timed out after ${FETCH_TIMEOUT_MS / 1000} s`);
    throw err;
  }
}

/** Counts bytes flowing through and fails once they pass `max`. */
function byteLimit(max: number, message: string): Transform {
  let total = 0;
  return new Transform({
    transform(chunk: Buffer, _enc, cb) {
      total += chunk.length;
      cb(total > max ? new Error(message) : null, chunk);
    },
  });
}

/** Reads a .tar.gz stream whose entries sit under one top-level folder (GitHub's layout). */
export async function readTarball(input: Readable, limits: Limits = LIMITS): Promise<Loaded> {
  const files: SourceFile[] = [];
  const oversized: string[] = [];
  const links: Link[] = [];
  let skipped = 0;

  const extract = tar.extract();
  // Metering the gunzip output (not header sizes) also bounds zero padding and directory/skipped entry floods.
  const piping = pipeline(
    input,
    byteLimit(limits.maxArchiveBytes, "Archive is larger than the download limit"),
    createGunzip(),
    byteLimit(limits.maxTotalBytes, "Archive expands beyond the size limit"),
    extract,
  );
  piping.catch(() => {}); // surfaced through the iterator below or the final await

  try {
    for await (const entry of extract) {
      const { header } = entry;
      if (header.type !== "file") {
        entry.resume();
        const path = posix.normalize(header.name.split("/").slice(1).join("/") || ".");
        if ((header.type === "symlink" || header.type === "link") && !isUnsafePath(header.name) && !isUnsafePath(path)) {
          // Every link is kept so chains and linked folders resolve; only checked ones are scanned (addLinkedFiles).
          // A symlink target is relative to the link's folder; a hard link names an archive path under the top folder.
          const name = header.linkname ?? "";
          const target = /^[\\/]/.test(name)
            ? name
            : header.type === "symlink"
              ? posix.normalize(posix.join(posix.dirname(path), name))
              : posix.normalize(name.split("/").slice(1).join("/") || ".");
          links.push({ path, target });
          if (!isLinkChecked(path)) skipped++;
          continue;
        }
        if (header.type !== "directory") skipped++; // devices, unsafe links
        continue;
      }
      const size = header.size ?? 0;
      // Check the raw name before stripping the top folder, then the normalized remainder.
      const path = posix.normalize(header.name.split("/").slice(1).join("/") || ".");
      if (isUnsafePath(header.name) || path === "." || isUnsafePath(path) || isSkippedPath(path)) {
        entry.resume();
        skipped++;
        continue;
      }
      if (size > limits.maxFileBytes) {
        entry.resume();
        skipped++;
        oversized.push(path);
        continue;
      }
      if (files.length >= limits.maxFiles) throw new Error(`Repository has more than ${limits.maxFiles} files`);
      const chunks: Buffer[] = [];
      for await (const chunk of entry) chunks.push(chunk as Buffer);
      const file = toSourceFile(path, Buffer.concat(chunks));
      if (file) files.push(file);
      else skipped++;
    }
  } catch (err) {
    input.destroy();
    throw err;
  }
  await piping;
  const notes = addLinkedFiles(files, links, limits);
  return { files, skipped: skipped + notes.length, oversized, notes };
}
