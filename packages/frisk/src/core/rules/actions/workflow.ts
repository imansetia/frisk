import { type Document, type Node, type Pair, type Scalar, YAMLMap, YAMLSeq, isAlias, isMap, isScalar, isSeq, parseDocument, visit } from "yaml";
import type { SourceFile } from "../../types.js";
import { lineAt } from "../util.js";

export const isWorkflow = (file: SourceFile) => /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(file.path);
/** Composite actions run their own `run:` steps and `uses:` other actions. */
export const isActionFile = (file: SourceFile) => /(^|\/)action\.ya?ml$/i.test(file.path);
export const isWorkflowOrAction = (file: SourceFile) => isWorkflow(file) || isActionFile(file);

const cache = new WeakMap<SourceFile, Document.Parsed | null>();
// `*alias` → the anchored node, filled at parse time so every helper below sees through aliases.
const aliasTarget = new WeakMap<object, unknown>();

/** The parsed YAML document (data only: no custom tags, no code), or null if it does not parse cleanly. */
export function yamlDoc(file: SourceFile): Document.Parsed | null {
  if (!cache.has(file)) {
    const doc = parseDocument(file.text, { uniqueKeys: false, customTags: [], prettyErrors: false });
    if (!doc.errors.length) visit(doc, { Alias: (_, node) => void aliasTarget.set(node, node.resolve(doc)) });
    cache.set(file, doc.errors.length ? null : doc);
  }
  return cache.get(file)!;
}

/** The node itself, or what an alias points to (aliases of aliases included). */
export const deref = (node: unknown): unknown => {
  for (let i = 0; i < 16 && isAlias(node); i++) node = aliasTarget.get(node as object);
  return node;
};

export const lineOfNode = (file: SourceFile, node: unknown) => {
  const range = (deref(node) as Node | null | undefined)?.range;
  return range ? lineAt(file.text, range[0]) : 1;
};
/** Column (0-based) of an offset: the indentation to reuse when inserting sibling keys. */
export const columnAt = (text: string, offset: number) => offset - (text.lastIndexOf("\n", offset - 1) + 1);

export const scalar = (node: unknown): Scalar | null => {
  const n = deref(node);
  return isScalar(n) ? n : null;
};
export const text = (node: unknown) => {
  const n = deref(node);
  return isScalar(n) && typeof n.value === "string" ? n.value : "";
};
export const pair = (map: unknown, key: string): Pair | undefined => {
  const m = deref(map);
  return isMap(m) ? (m as YAMLMap).items.find((p) => text(p.key) === key || (isScalar(p.key) && p.key.value === key)) : undefined;
};
/** Value under `key`, aliases resolved. */
export const get = (map: unknown, key: string): unknown => deref(pair(map, key)?.value);
/** True when the value under `key` is written as an alias: fixes leave those alone (editing the anchor changes every use). */
export const isAliased = (map: unknown, key: string) => isAlias(pair(map, key)?.value);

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
    if (isSeq(seq)) for (const item of (seq as YAMLSeq).items) {
      const s = deref(item);
      if (isMap(s)) out.push({ node: s as YAMLMap, job, jobId });
    }
  };
  for (const [id, job] of jobs(doc)) add(get(job, "steps"), job, id);
  add(get(get(doc.contents, "runs"), "steps"), null, "");
  return out;
}

/** Jobs as [id, map] pairs. */
export const jobs = (doc: Document.Parsed): [string, YAMLMap][] => {
  const j = get(doc.contents, "jobs");
  return isMap(j) ? j.items.flatMap((p) => {
    const job = deref(p.value);
    return isMap(job) ? [[text(p.key), job as YAMLMap] as [string, YAMLMap]] : [];
  }) : [];
};

/** Event names in `on:` (string, list or map form). */
export function triggers(doc: Document.Parsed): string[] {
  const on = get(doc.contents, "on");
  if (isScalar(on)) return [String(on.value)];
  if (isSeq(on)) return on.items.map((i) => String(scalar(i)?.value ?? ""));
  if (isMap(on)) return on.items.map((p) => text(p.key));
  return [];
}

/** Events that run with the base repo's secrets and a write token even when a fork triggers them. */
export const PRIVILEGED = new Set(["pull_request_target", "workflow_run", "issue_comment"]);

/** Names of env vars set at workflow, job or step level, for collision checks. */
export const envNames = (doc: Document.Parsed, step: Step): Set<string> => {
  const names = new Set<string>();
  for (const map of [get(doc.contents, "env"), step.job && get(step.job, "env"), get(step.node, "env")]) {
    if (isMap(map)) for (const p of map.items) names.add(text(p.key));
  }
  return names;
};
