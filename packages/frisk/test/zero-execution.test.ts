import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "vitest";

// Frisk's core promise: nothing in src/ can run code or write to disk.
// shortcut: regex over comment-stripped text, not an AST (TypeScript 7 has no JS compiler API); upgrade to a
// parser devDependency once rule files need patterns like /eval\(/ inside regex literals.
const FORBIDDEN = [
  /["'`](node:)?(child_process|vm|worker_threads|cluster|module|inspector|wasi|repl)["'`]/,
  /\brequire\b/,
  /\bimport\s*\(/,
  /\beval\b/,
  /\bFunction\s*\(/,
  /\bWebAssembly\b/,
  /\bdlopen\b/,
  /\.binding\s*\(/,
  /\b(writeFile|appendFile|createWriteStream|copyFile|symlink|mkdir)(Sync)?\b/,
];

const stripComments = (text: string) =>
  text.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(^|[^:\\])\/\/.*$/gm, "$1");

const violations = (text: string) => FORBIDDEN.filter((re) => re.test(stripComments(text))).map(String);

it("src/ contains no code-execution or disk-write primitives", async () => {
  const src = join(import.meta.dirname, "../src");
  const files = (await readdir(src, { recursive: true })).filter((f) => /\.[cm]?[jt]sx?$/.test(f));
  expect(files.length).toBeGreaterThan(0);
  const all: string[] = [];
  for (const file of files) for (const v of violations(await readFile(join(src, file), "utf8"))) all.push(`${file}: ${v}`);
  expect(all).toEqual([]);
});

it.each([
  'Function("return process")()',
  '(0, eval)("1")',
  'import/* */("x")',
  "eval// c\n(s)",
  'import { createRequire } from "node:module"',
  "WebAssembly.instantiate(b)",
  "process.dlopen(m, p)",
  'import { exec } from "child_process"',
  'import { writeFile } from "node:fs/promises"',
])("catches %s", (code) => expect(violations(code)).not.toEqual([]));
