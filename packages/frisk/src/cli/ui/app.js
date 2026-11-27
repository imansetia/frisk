// Frisk local UI. Everything from a scanned repo is shown with textContent, never parsed as HTML.
"use strict";

const $ = (id) => document.getElementById(id);
const ORDER = { critical: 0, high: 1, medium: 2, low: 3 };
const MODULE_LABEL = { core: "Core", install: "Install", agent: "AI agent & MCP", actions: "Actions", secrets: "Secrets", deps: "Dependencies" };
// Control, bidi and invisible characters: shown as a visible marker so a finding cannot hide or reorder its own text.
const HIDDEN = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u00AD\u061C\u200B-\u200F\u2028\u2029\u202A-\u202E\u2060-\u2069\uFEFF]|[\u{E0000}-\u{E01EF}]/gu;

let report = null;
let filter = null;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

/** Text with hidden characters replaced by marker spans like [U+202E]. */
function visible(text, parentTag) {
  const out = document.createElement(parentTag || "span");
  let last = 0;
  for (const m of String(text).matchAll(HIDDEN)) {
    out.append(text.slice(last, m.index));
    out.append(el("span", "mark-invisible", "U+" + m[0].codePointAt(0).toString(16).toUpperCase().padStart(4, "0")));
    last = m.index + m[0].length;
  }
  out.append(text.slice(last));
  return out;
}

function setStatus(text, isError) {
  $("status").replaceChildren(visible(text));
  $("status").className = "status" + (isError ? " error" : "");
}

async function runScan(target) {
  const go = $("go");
  go.disabled = true;
  setStatus("Scanning " + target + " …");
  $("result").hidden = true;
  const query = "target=" + encodeURIComponent(target) + ($("patch").checked ? "&patch=1" : "");
  history.replaceState(null, "", "?" + query);
  try {
    // The custom header is what the server checks to know the request comes from this page (see serve.ts).
    const res = await fetch("/api/scan?" + query, { headers: { "x-frisk-ui": "1" } });
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || "Scan failed (" + res.status + ")");
    report = body;
    filter = null;
    render();
    setStatus("");
  } catch (err) {
    setStatus(err.message, true);
  } finally {
    go.disabled = false;
  }
}

function render() {
  const r = report;
  $("result").hidden = false;
  const verdict = $("verdict");
  verdict.textContent = r.verdict;
  verdict.className = "verdict " + r.verdict;
  $("score").textContent = String(r.score);
  $("target-name").replaceChildren(visible(r.target + (r.ref && r.ref !== "HEAD" ? "@" + r.ref : "")));
  $("stats").textContent =
    r.findings.length + " finding(s) · " + r.scannedFiles + " files scanned, " + r.skippedFiles + " skipped · " + (r.durationMs / 1000).toFixed(1) + " s";

  const hostile = r.findings.some((f) => f.module === "install" && f.severity === "critical");
  $("warning").hidden = !hostile;
  $("warning").textContent = hostile ? "Do not install: this repo runs attack code on install. No patches are offered." : "";

  $("notes").replaceChildren(...(r.notes || []).map((n) => visible(n, "li")));
  renderFilters();
  renderFindings();
  renderPatches();
}

function renderFilters() {
  const counts = {};
  for (const f of report.findings) counts[f.module] = (counts[f.module] || 0) + 1;
  const buttons = [["All", null, report.findings.length], ...Object.keys(counts).map((m) => [MODULE_LABEL[m] || m, m, counts[m]])];
  $("filters").replaceChildren(
    ...buttons.map(([label, module, count]) => {
      const b = el("button", "", label + " (" + count + ")");
      b.type = "button";
      b.setAttribute("aria-pressed", String(filter === module));
      b.addEventListener("click", () => {
        filter = module;
        renderFilters();
        renderFindings();
      });
      return b;
    }),
  );
}

function renderFindings() {
  const list = report.findings
    .filter((f) => filter === null || f.module === filter)
    .sort((a, b) => ORDER[a.severity] - ORDER[b.severity] || a.file.localeCompare(b.file) || a.line - b.line);
  if (!list.length) {
    $("findings").replaceChildren(el("li", "empty", report.findings.length ? "No findings in this module." : "No findings."));
    return;
  }
  $("findings").replaceChildren(
    ...list.map((f) => {
      const li = el("li", "finding " + f.severity);
      const head = el("div", "head");
      head.append(el("span", "sev " + f.severity, f.severity), el("span", "rule", f.ruleId));
      const where = el("span", "where");
      where.append(visible(f.file + ":" + f.line));
      head.append(where);
      if (f.context !== "source") head.append(el("span", "ctx", f.context));
      li.append(head, visible(f.message, "p"));
      li.lastChild.className = "msg";
      if (f.evidence) {
        const code = visible(f.evidence, "code");
        code.className = "evidence";
        li.append(code);
      }
      return li;
    }),
  );
}

function renderPatches() {
  const patches = report.patches || [];
  $("tab-patches").textContent = "Patches (" + patches.length + ")";
  $("copy-all").hidden = !patches.length;
  if (!patches.length) {
    $("patches").replaceChildren(el("p", "empty", "Nothing here can be fixed automatically."));
    return;
  }
  $("patches").replaceChildren(
    ...patches.map((p) => {
      const box = el("div", "patch");
      const bar = el("div", "bar");
      const title = el("div");
      title.append(visible(p.file, "strong"), document.createTextNode(" · " + p.ruleIds.join(", ")));
      const copy = el("button", "secondary", "Copy");
      copy.type = "button";
      copy.addEventListener("click", () => copyText(p.diff, copy));
      bar.append(title, copy);
      const pre = el("pre");
      for (const line of p.diff.split("\n")) {
        const kind = line.startsWith("@@") ? "hunk" : line.startsWith("+") && !line.startsWith("+++") ? "add" : line.startsWith("-") && !line.startsWith("---") ? "del" : "";
        const span = visible(line || " ");
        span.className = kind;
        pre.append(span);
      }
      box.append(bar, pre);
      return box;
    }),
  );
}

async function copyText(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    const label = button.textContent;
    button.textContent = "Copied";
    setTimeout(() => (button.textContent = label), 1500);
  } catch {
    setStatus("Copy failed: select the diff and copy it by hand.", true);
  }
}

function selectTab(name) {
  for (const t of ["findings", "patches"]) {
    $("tab-" + t).setAttribute("aria-selected", String(t === name));
    $("panel-" + t).hidden = t !== name;
  }
}

$("scan-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const target = $("target").value.trim();
  if (target) runScan(target);
});
for (const b of document.querySelectorAll(".example")) {
  b.addEventListener("click", () => {
    $("target").value = b.dataset.target;
    runScan(b.dataset.target);
  });
}
$("tab-findings").addEventListener("click", () => selectTab("findings"));
$("tab-patches").addEventListener("click", () => selectTab("patches"));
$("copy-all").addEventListener("click", () => copyText(report.patches.map((p) => p.diff).join(""), $("copy-all")));

// A link can fill in the form but never starts a scan by itself; the user presses Scan.
const initial = new URLSearchParams(location.search);
if (initial.get("target")) {
  $("target").value = initial.get("target");
  $("patch").checked = initial.get("patch") === "1";
}
