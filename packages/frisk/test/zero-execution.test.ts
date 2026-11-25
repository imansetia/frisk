import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "vitest";

// Frisk's core promise: nothing in src/ can run code. Any of these would make that promise unverifiable.
const FORBIDDEN = [
  /from\s+["'](node:)?(child_process|vm|worker_threads|cluster)["']/,
  /\brequire\s*\(/,
  /\bimport\s*\(/,
  /\beval\s*\(/,
  /\bnew\s+Function\s*\(/,
];

it("src/ contains no code-execution primitives", async () => {
  const src = join(import.meta.dirname, "../src");
  const files = (await readdir(src, { recursive: true })).filter((f) => f.endsWith(".ts"));
  expect(files.length).toBeGreaterThan(0);
  const violations: string[] = [];
  for (const file of files) {
    const text = await readFile(join(src, file), "utf8");
    for (const re of FORBIDDEN) if (re.test(text)) violations.push(`${file}: ${re}`);
  }
  expect(violations).toEqual([]);
});
