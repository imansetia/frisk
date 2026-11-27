import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "vitest";

// Frisk's core promise: nothing in src/ can run code or write to disk.
// shortcut: a regex tokenizer, not a real parser (TypeScript 7 has no JS compiler API); it blanks comments,
// strings and regex literals so rule files may hold patterns like /eval\(/. Upgrade to a parser devDependency if it misfires.
const BANNED_MODULE = /^(node:)?(child_process|vm|worker_threads|cluster|module|inspector|wasi|repl)$/;
const FORBIDDEN = [
  /\brequire\b/,
  /\bimport\s*\(/,
  /\beval\b/,
  /\bFunction\s*\(/,
  /\bWebAssembly\b/,
  /\bdlopen\b/,
  /\.binding\s*\(/,
  /\b(writeFile|appendFile|createWriteStream|copyFile|symlink|mkdir)(Sync)?\b/,
];

const LITERALS =
  /\/\*[\s\S]*?\*\/|\/\/[^\n]*|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`|(?<=(?:^|[(,=:[!&|?{};]|\breturn)\s*)\/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n[])+\/[dgimsuyv]*/gm;
const SPECIFIER = /\b(?:from|import)\s*["']([^"']+)["']/g;

// Comments go first so `from /* c */ "x"` is still seen; template literals keep their ${…} code.
const blank = (keepStrings: boolean) => (m: string) =>
  m.startsWith("/*") || m.startsWith("//")
    ? " "
    : keepStrings
      ? m
      : m.startsWith("`")
        ? (m.match(/\$\{[^}]*\}/g) ?? []).join(" ") || " "
        : " ";

function violations(text: string): string[] {
  const noComments = text.replace(LITERALS, blank(true));
  const found = [...noComments.matchAll(SPECIFIER)].map((m) => m[1]).filter((s) => BANNED_MODULE.test(s));
  const code = text.replace(LITERALS, blank(false));
  return [...found, ...FORBIDDEN.filter((re) => re.test(code)).map(String)];
}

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
  'const u = "https://x"; eval(u)',
  "const x = `${eval(\"1+1\")}`;",
  'import { execSync } from /* c */ "node:child_process";',
])("catches %s", (code) => expect(violations(code)).not.toEqual([]));

it("ignores patterns inside regex, string and comment literals", () => {
  expect(violations('const re = /eval\\s*\\(|require\\(/i;\nconst m = "uses eval and child_process"; // require()\nconst d = a / b / c;')).toEqual([]);
});

it("src/ and test/ hold no raw invisible or bidi characters (write them as escapes)", async () => {
  const root = join(import.meta.dirname, "..");
  const files = [
    ...(await readdir(join(root, "src"), { recursive: true })).map((f) => join(root, "src", f)),
    ...(await readdir(join(root, "test"), { recursive: true })).map((f) => join(root, "test", f)),
  ].filter((f) => /\.[cm]?[jt]sx?$/.test(f));
  const raw = /[\u00AD\u061C\u200B-\u200F\u2028\u2029\u202A-\u202E\u2060-\u2069\uFEFF\u{E0000}-\u{E01EF}]/u;
  const offenders: string[] = [];
  for (const f of files) if (raw.test(await readFile(f, "utf8"))) offenders.push(f);
  expect(offenders).toEqual([]);
}, 20_000); // reads every file: slow disks and virus scanners pushed it past 5 s (audit #5)
