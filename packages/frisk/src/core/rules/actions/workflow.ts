import { type Document, type Node, type Pair, type Scalar, YAMLMap, YAMLSeq, isMap, isScalar, isSeq, parseDocument } from "yaml";
import type { SourceFile } from "../../types.js";
import { lineAt } from "../util.js";

export const isWorkflow = (file: SourceFile) => /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(file.path);
/** Composite actions run their own `run:` steps and `uses:` other actions. */
export const isActionFile = (file: SourceFile) => /(^|\/)action\.ya?ml$/i.test(file.path);
export const isWorkflowOrAction = (file: SourceFile) => isWorkflow(file) || isActionFile(file);

const cache = new WeakMap<SourceFile, Document.Parsed | null>();

/** The parsed YAML document (data only: no custom tags, no code), or null if it does not parse cleanly. */
export function yamlDoc(file: SourceFile): Document.Parsed | null {
  if (!cache.has(file)) {
    const doc = parseDocument(file.text, { uniqueKeys: false, customTags: [], prettyErrors: false });
    cache.set(file, doc.errors.length ? null : doc);
  }
  return cache.get(file)!;
}

export const lineOfNode = (file: SourceFile, node: unknown) => {
  const range = (node as Node | null | undefined)?.range;
  return range ? lineAt(file.text, range[0]) : 1;
};
/** Column (0-based) of an offset: the indentation to reuse when inserting sibling keys. */
export const columnAt = (text: string, offset: number) => offset - (text.lastIndexOf("\n", offset - 1) + 1);

export const scalar = (node: unknown): Scalar | null => (isScalar(node) ? node : null);
export const text = (node: unknown) => (isScalar(node) && typeof node.value === "string" ? node.value : "");
export const pair = (map: unknown, key: string): Pair | undefined =>
  isMap(map) ? (map as YAMLMap).items.find((p) => text(p.key) === key || (isScalar(p.key) && p.key.value === key)) : undefined;
export const get = (map: unknown, key: string): unknown => pair(map, key)?.value;

export interface Step {
  node: YAMLMap;
  /** `jobs.<id>` map, or null for a composite action. */
  job: YAMLMap | null;
  jobId: string;
}

/** Every step of every job (workflow) or of `runs.steps` (composite action). */
export function steps(doc: Document.Parsed): Step[] {
  const out: Step[] = [];
  const add = (seq: unknown, job: YAMLMap | null, jobId: string) => {
    if (isSeq(seq)) for (const s of (seq as YAMLSeq).items) if (isMap(s)) out.push({ node: s as YAMLMap, job, jobId });
  };
  const jobs = get(doc.contents, "jobs");
  if (isMap(jobs)) for (const p of jobs.items) if (isMap(p.value)) add(get(p.value, "steps"), p.value as YAMLMap, text(p.key));
  add(get(get(doc.contents, "runs"), "steps"), null, "");
  return out;
}

/** Jobs as [id, map] pairs. */
export const jobs = (doc: Document.Parsed): [string, YAMLMap][] => {
  const j = get(doc.contents, "jobs");
  return isMap(j) ? j.items.flatMap((p) => (isMap(p.value) ? [[text(p.key), p.value as YAMLMap] as [string, YAMLMap]] : [])) : [];
};

/** Event names in `on:` (string, list or map form). */
export function triggers(doc: Document.Parsed): string[] {
  const on = get(doc.contents, "on");
  if (isScalar(on)) return [String(on.value)];
  if (isSeq(on)) return on.items.map((i) => String(isScalar(i) ? i.value : ""));
  if (isMap(on)) return on.items.map((p) => text(p.key));
  return [];
}
