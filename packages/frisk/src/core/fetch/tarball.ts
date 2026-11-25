import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import type { ReadableStream as WebReadableStream } from "node:stream/web";
import { createGunzip } from "node:zlib";
import tar from "tar-stream";
import { LIMITS, type Limits, isSkippedPath, isUnsafePath, toSourceFile } from "../vfs.js";
import type { Loaded, SourceFile } from "../types.js";

export interface GitHubTarget {
  owner: string;
  repo: string;
  ref: string;
}

const GITHUB_URL =
  /^(?:https?:\/\/)?(?:www\.)?github\.com\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/tree\/([^#?\s]+?))?\/?(?:#(\S+))?$/;

export function parseGitHubUrl(input: string): GitHubTarget | null {
  const m = input.trim().match(GITHUB_URL);
  return m ? { owner: m[1], repo: m[2], ref: m[4] ?? m[3] ?? "HEAD" } : null;
}

/** Downloads the repo as one tarball and reads it in memory. Nothing is written to disk or executed. */
export async function fetchGitHub(target: GitHubTarget, limits: Limits = LIMITS): Promise<Loaded> {
  const ref = target.ref.split("/").map(encodeURIComponent).join("/");
  const res = await fetch(`https://codeload.github.com/${target.owner}/${target.repo}/tar.gz/${ref}`);
  if (res.status === 404) throw new Error(`Repository or ref not found: ${target.owner}/${target.repo}@${target.ref}`);
  if (!res.ok || !res.body) throw new Error(`GitHub returned HTTP ${res.status}`);
  if (Number(res.headers.get("content-length")) > limits.maxArchiveBytes) throw new Error("Archive is larger than 50 MB");
  return readTarball(Readable.fromWeb(res.body as WebReadableStream), limits);
}

/** Reads a .tar.gz stream whose entries sit under one top-level folder (GitHub's layout). */
export async function readTarball(input: Readable, limits: Limits = LIMITS): Promise<Loaded> {
  const files: SourceFile[] = [];
  let skipped = 0;
  let compressed = 0;
  let expanded = 0;

  const countCompressed = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      compressed += chunk.length;
      cb(compressed > limits.maxArchiveBytes ? new Error("Archive is larger than the download limit") : null, chunk);
    },
  });
  const extract = tar.extract();
  const piping = pipeline(input, countCompressed, createGunzip(), extract);
  piping.catch(() => {}); // surfaced through the iterator below or the final await

  try {
    for await (const entry of extract) {
      const { header } = entry;
      if (header.type !== "file") {
        entry.resume();
        if (header.type !== "directory") skipped++; // symlinks, hard links, devices
        continue;
      }
      const size = header.size ?? 0;
      expanded += size;
      if (expanded > limits.maxTotalBytes) throw new Error("Archive expands beyond the size limit");
      const path = header.name.split("/").slice(1).join("/");
      if (!path || isUnsafePath(path) || isSkippedPath(path) || size > limits.maxFileBytes) {
        entry.resume();
        skipped++;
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
  return { files, skipped };
}
