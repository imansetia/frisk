import type { Edit, SourceFile } from "../types.js";
import { codeText, lineAt } from "./util.js";

export type JsonPath = (string | number)[];

interface Span {
  start: number;
  end: number;
}

const cache = new WeakMap<SourceFile, Map<string, Span> | null>();
const key = (path: JsonPath) => JSON.stringify(path);

/**
 * Offsets of every value in a JSON/JSONC file, by path. Works on the comment-blanked text, tolerates trailing
 * commas, and decodes nothing it does not need, so `"/"` is located as the token it is.
 * Returns null when the file is not valid JSON(C).
 */
function spans(file: SourceFile): Map<string, Span> | null {
  if (cache.has(file)) return cache.get(file)!;
  const t = codeText(file);
  const out = new Map<string, Span>();
  let i = 0;
  const ws = () => {
    while (i < t.length && (t[i] === " " || t[i] === "\t" || t[i] === "\n" || t[i] === "\r")) i++;
  };
  const string = (): string => {
    const start = i++;
    while (i < t.length && t[i] !== '"') i += t[i] === "\\" ? 2 : 1;
    if (i >= t.length) throw new Error("unterminated string");
    return JSON.parse(t.slice(start, ++i)) as string;
  };
  const value = (path: JsonPath): void => {
    ws();
    const start = i;
    if (t[i] === "{" || t[i] === "[") {
      const object = t[i++] === "{";
      for (let n = 0; ; n++) {
        ws();
        if (t[i] === (object ? "}" : "]")) break;
        let k: string | number = n;
        if (object) {
          if (t[i] !== '"') throw new Error("expected key");
          k = string();
          ws();
          if (t[i++] !== ":") throw new Error("expected :");
        }
        value([...path, k]);
        ws();
        if (t[i] === ",") i++;
        else if (t[i] !== (object ? "}" : "]")) throw new Error("expected , or close");
      }
      i++;
    } else if (t[i] === '"') string();
    else {
      const m = /^(?:-?\d[\d.eE+-]*|true|false|null)/.exec(t.slice(i, i + 64));
      if (!m) throw new Error("unexpected token");
      i += m[0].length;
    }
    out.set(key(path), { start, end: i }); // a duplicate key keeps the last one, like JSON.parse
  };
  let result: Map<string, Span> | null = null;
  try {
    value([]);
    ws();
    if (i === t.length) result = out;
  } catch {
    result = null; // invalid JSON or nesting deep enough to overflow the stack
  }
  cache.set(file, result);
  return result;
}

/** Offsets and 1-based line of the value at `path`, or null if absent. */
export function locate(file: SourceFile, path: JsonPath): (Span & { line: number }) | null {
  const span = spans(file)?.get(key(path));
  return span ? { ...span, line: lineAt(file.text, span.start) } : null;
}

/** Line of the value at `path`, or 1. */
export const lineOfPath = (file: SourceFile, path: JsonPath) => locate(file, path)?.line ?? 1;

/** An edit replacing exactly the value at `path` with `value` (JSON-encoded); null if it cannot be located. */
export function replaceAt(file: SourceFile, path: JsonPath, value: string): Edit | null {
  const span = locate(file, path);
  return span ? { start: span.start, end: span.end, text: JSON.stringify(value) } : null;
}
