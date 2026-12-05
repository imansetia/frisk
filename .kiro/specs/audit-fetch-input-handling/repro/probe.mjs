// Run: node probe.mjs   (after: cd packages/frisk && npx tsc -p . --outDir ../../.kiro/specs/audit-fetch-input-handling/repro/build)
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, symlinkSync } from "node:fs";
import { execSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { gzipSync } from "node:zlib";
import tar from "tar-stream";
import { readTarball, fetchGitHub } from "./build/core/fetch/tarball.js";
import { readLocal } from "./build/core/fetch/local.js";
import { scanFiles } from "./build/core/scan.js";

const poison = readFileSync(new URL("../../../../fixtures/poisoned-skill/CLAUDE.md", import.meta.url), "utf8");
async function tgz(entries) {
  const pack = tar.pack();
  for (const e of entries) pack.entry({ name: e.name, type: e.type ?? "file", linkname: e.linkname }, e.body ?? "");
  pack.finalize();
  const cs = [];
  for await (const c of pack) cs.push(c);
  return gzipSync(Buffer.concat(cs));
}
const verdict = (files) => scanFiles(files).map((f) => `${f.severity}:${f.ruleId}`).join(", ") || "(no findings)";

// A: CLAUDE.md as real file vs. as symlink to a poisoned file in the same repo
const real = await readTarball(Readable.from(await tgz([{ name: "r/CLAUDE.md", body: poison }])));
const link = await readTarball(Readable.from(await tgz([
  { name: "r/CLAUDE.md", type: "symlink", linkname: "docs/notes.md" },
  { name: "r/docs/notes.md", body: poison },
])));
console.log("A real file   ->", verdict(real.files), "| skipped", real.skipped);
console.log("A symlink     ->", verdict(link.files), "| skipped", link.skipped);

// B: fetchGitHub error messages with mocked fetch
const realFetch = globalThis.fetch;
globalThis.fetch = async () => { throw Object.assign(new TypeError("fetch failed"), { cause: Object.assign(new Error("getaddrinfo ENOTFOUND codeload.github.com"), { code: "ENOTFOUND" }) }); };
await fetchGitHub({ owner: "a", repo: "b", ref: "HEAD" }).catch((e) => console.log("B network error ->", JSON.stringify(e.message)));

const keep = setInterval(() => {}, 100); // AbortSignal.timeout timers are unref'd; a real socket keeps the loop alive
// C: stalled body with a short timeout (AbortSignal.timeout patched to 300 ms)
const realTimeout = AbortSignal.timeout;
AbortSignal.timeout = () => realTimeout.call(AbortSignal, 300);
globalThis.fetch = async (_u, { signal }) => new Response(new ReadableStream({
  start(c) { c.enqueue(new Uint8Array([0x1f, 0x8b])); signal.addEventListener("abort", () => c.error(signal.reason)); },
}));
await fetchGitHub({ owner: "a", repo: "b", ref: "HEAD" }).catch((e) => console.log("C stalled body ->", e.name, JSON.stringify(e.message)));
AbortSignal.timeout = realTimeout; clearInterval(keep);
globalThis.fetch = realFetch;

// D: junction inside the scanned folder (Windows) / unreadable subfolder
const d = mkdtempSync(join(tmpdir(), "frisk-d-"));
mkdirSync(join(d, "real")); writeFileSync(join(d, "real", "x.js"), "1");
try { execSync(`cmd /c mklink /J "${join(d, "j")}" "${join(d, "real")}"`, { stdio: "ignore" }); } catch {}
const loc = await readLocal(d);
console.log("D junction    -> files", loc.files.map((f) => f.path), "skipped", loc.skipped);

