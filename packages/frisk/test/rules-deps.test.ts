import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { type OsvClient, vulnFindings } from "../src/core/deps/osv.js";
import { doNotInstall } from "../src/core/patch/index.js";
import { dependencies, minVersion, parseManifest } from "../src/core/rules/deps/manifests.js";
import { oneEditApart, typosquat } from "../src/core/rules/deps/typosquat.js";
import { RULES } from "../src/core/rules/index.js";
import { scan } from "../src/core/scan.js";
import { toSourceFile } from "../src/core/vfs.js";

const file = (path: string, text: string) => toSourceFile(path, Buffer.from(text))!;

/** Recorded-style OSV answers: vulnerable versions map to advisory ids with severities. */
function fakeOsv(db: Record<string, { id: string; severity: "critical" | "high" | "medium" | "low" | null; cve?: string }[]>): OsvClient & { asked: string[] } {
  const asked: string[] = [];
  const advisories = new Map(Object.values(db).flat().map((a) => [a.id, a]));
  return {
    asked,
    async query(packages) {
      const ids = packages.map((p) => {
        asked.push(`${p.ecosystem}:${p.name}@${p.version}`);
        return (db[`${p.ecosystem}:${p.name}@${p.version}`] ?? []).map((a) => a.id);
      });
      return { ids, truncated: 0 };
    },
    async advisory(id) {
      const a = advisories.get(id);
      return a ? { id, aliases: a.cve ? [a.cve] : [], summary: `${id} summary`, severity: a.severity } : null;
    },
  };
}

describe("minVersion", () => {
  it.each([
    ["^1.2.3", "1.2.3", false], ["~1.2", "1.2.0", false], [">=2.0.0 <3", "2.0.0", false], ["1.2.3", "1.2.3", true],
    ["1.0.0-beta.1", "1.0.0-beta.1", true], ["1.0.0-next.1", "1.0.0-next.1", true], ["1.x", "1.0.0", false],
    ["1.2", "1.2.0", false], ["1.2.3 || 2.0.0", "1.2.3", false], ["1.2.3 - 2.0.0", "1.2.3", false],
  ] as const)("npm %s → %s", (range, version, exact) => expect(minVersion(range)).toEqual({ version, exact }));
  it.each([
    ["==2.19.0", "2.19.0", true], ["==1.2", "1.2.0", true], ["~=1.4", "1.4.0", false], ["<2.0,>=1.0", "1.0.0", false], [">=1.0,<2", "1.0.0", false],
  ] as const)("PyPI %s → %s", (range, version, exact) => expect(minVersion(range, "PyPI")).toEqual({ version, exact }));
  it.each(["*", "latest", "workspace:*", "git+https://x", "file:../a", "npm:other@1", "<2.0.0", ""])("skips %s", (range) => {
    expect(minVersion(range)).toBeNull();
  });
});

describe("manifests", () => {
  it("reads package.json groups with dev flags and lines", () => {
    const deps = parseManifest(file("package.json", JSON.stringify({ dependencies: { lodash: "^4.17.4" }, devDependencies: { jest: "29.0.0" } }, null, 2)));
    expect(deps.map((d) => [d.name, d.version, d.approximate, d.dev, d.line])).toEqual([["lodash", "4.17.4", true, false, 3], ["jest", "29.0.0", false, true, 6]]);
  });
  it("reads package-lock v3 with nested and scoped packages", () => {
    const lock = { lockfileVersion: 3, packages: { "": { name: "x" }, "node_modules/a": { version: "1.0.0" }, "node_modules/a/node_modules/@s/b": { version: "2.0.0", dev: true } } };
    expect(parseManifest(file("package-lock.json", JSON.stringify(lock, null, 2))).map((d) => [d.name, d.version, d.dev])).toEqual([["a", "1.0.0", false], ["@s/b", "2.0.0", true]]);
  });
  it("reads requirements.txt and normalises names", () => {
    const text = "# deps\nRequests==2.19.0\nPyYAML>=5.1 ; python_version > '3'\n-r other.txt\ngit+https://x\nflask\n";
    expect(parseManifest(file("requirements.txt", text)).map((d) => [d.name, d.version, d.approximate, d.line])).toEqual([
      ["requests", "2.19.0", false, 2], ["pyyaml", "5.1.0", true, 3], ["flask", null, true, 6],
    ]);
  });
  it("reads pyproject PEP 621 and Poetry layouts", () => {
    const text = '[project]\nname = "x"\ndependencies = [\n  "httpx>=0.24",\n  "rich==13.0.0",\n]\n[tool.poetry.dependencies]\npython = "^3.10"\ndjango = "^4.2"\n[tool.poetry.group.dev.dependencies]\npytest = { version = "7.0.0" }\n';
    expect(parseManifest(file("pyproject.toml", text)).map((d) => [d.name, d.version, d.dev])).toEqual([
      ["httpx", "0.24.0", false], ["rich", "13.0.0", false], ["django", "4.2.0", false], ["pytest", "7.0.0", true],
    ]);
  });
  it("prefers the lockfile over package.json in the same folder", () => {
    const files = [file("package.json", JSON.stringify({ dependencies: { a: "^1.0.0" } })), file("package-lock.json", JSON.stringify({ packages: { "node_modules/a": { version: "1.4.2" } } }))];
    expect(dependencies(files).map((d) => `${d.name}@${d.version}`)).toEqual(["a@1.4.2"]);
  });
});

describe("M4-VULN", () => {
  const osv = fakeOsv({
    "npm:lodash@4.17.4": [{ id: "GHSA-1", severity: "critical", cve: "CVE-2019-10744" }, { id: "GHSA-2", severity: "high" }],
    "npm:jest@29.0.0": [{ id: "GHSA-3", severity: "high" }],
    "PyPI:requests@2.19.0": [{ id: "PYSEC-1", severity: null }],
  });
  const files = [
    file("package.json", JSON.stringify({ dependencies: { lodash: "4.17.4" }, devDependencies: { jest: "29.0.0" } }, null, 2)),
    file("requirements.txt", "requests==2.19.0\nflask==3.0.0\n"),
  ];
  it("caps at high, CVE names first, dev deps one level lower, unknown as medium", async () => {
    const { findings } = await vulnFindings(files, osv);
    expect(findings.map((f) => [f.file, f.severity, f.evidence])).toEqual([
      ["package.json", "high", "lodash@4.17.4: CVE-2019-10744, GHSA-2"],
      ["package.json", "medium", "jest@29.0.0: GHSA-3"],
      ["requirements.txt", "medium", "requests@2.19.0: PYSEC-1"],
    ]);
  });
  it("rates range-estimated versions low and manifests outside the root one level lower", async () => {
    const o = fakeOsv({ "npm:lodash@4.17.4": [{ id: "GHSA-1", severity: "critical" }] });
    const found = await vulnFindings([file("package.json", JSON.stringify({ dependencies: { lodash: "^4.17.4" } })), file("docs/package.json", JSON.stringify({ dependencies: { lodash: "4.17.4" } }))], o);
    expect(found.findings.map((f) => [f.file, f.severity])).toEqual([["package.json", "low"], ["docs/package.json", "medium"]]);
    expect(found.findings[1].message).toContain("rated critical upstream");
  });
  it("asks OSV once per unique package version", async () => {
    const o = fakeOsv({});
    await vulnFindings([...files, file("sub/requirements.txt", "requests==2.19.0\n")], o);
    expect(o.asked.filter((a) => a === "PyPI:requests@2.19.0")).toHaveLength(1);
  });
  it("vuln-deps (built at test time): scan() adds findings; a failing OSV becomes a note, not a clean result", async () => {
    const dir = await mkdtemp(join(tmpdir(), "frisk-deps-"));
    try {
      await writeFile(join(dir, "package.json"), JSON.stringify({ dependencies: { lodash: "4.17.4" } }));
      const report = await scan(dir, RULES, { osv });
      expect(report.findings.map((f) => f.ruleId)).toEqual(["M4-VULN"]);
      expect(report.verdict).toBe("CAUTION"); // vulnerable, not hostile
      const down: OsvClient = { query: async () => { throw new Error("OSV returned HTTP 503"); }, advisory: async () => null };
      const failed = await scan(dir, RULES, { osv: down });
      expect(failed.findings).toEqual([]);
      expect(failed.notes).toEqual(["Dependency vulnerability check failed: OSV returned HTTP 503"]);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe("M4-TYPOSQUAT", () => {
  it.each([["lodahs", "lodash", true], ["reqeusts", "requests", true], ["expres", "express", true], ["react", "preact", true], ["lodash", "lodash", false], ["chalk", "chai", false]])(
    "oneEditApart(%s, %s) = %s",
    (a, b, want) => expect(oneEditApart(a, b)).toBe(want),
  );
  it("flags lookalikes of popular packages, not the popular ones themselves or short names", () => {
    const pkg = file("package.json", JSON.stringify({ dependencies: { lodahs: "1.0.0", preact: "10.0.0", tslint: "6.0.0", axois: "1.0.0", ws: "8.0.0" } }, null, 2));
    expect(typosquat.detect(pkg).map((f) => f.evidence)).toEqual(["lodahs ≈ lodash", "axois ≈ axios"]);
    expect(typosquat.detect(file("requirements.txt", "reqeusts==1.0\nrequests==2.0\n")).map((f) => f.evidence)).toEqual(["reqeusts ≈ requests"]);
  });
});

describe("M4-VULN scoring", () => {
  it("counts hygiene findings once per repo too", async () => {
    const { score } = await import("../src/core/score.js");
    const low = (ruleId: string, file: string) => ({ ruleId, module: "actions" as const, severity: "low" as const, file, line: 1, evidence: "", message: "", fixable: false, context: "source" as const });
    const many = Array.from({ length: 24 }, (_, i) => low("M3-UNPINNED-ACTION", `.github/workflows/w${i}.yml`));
    expect(score([...many, low("M1-HOOK-PRESENT", "a/package.json"), low("M1-HOOK-PRESENT", "b/package.json")])).toEqual({ score: 96, verdict: "SAFE" });
  });
  it("counts once for the whole repo, at its worst severity", async () => {
    const { score } = await import("../src/core/score.js");
    const vuln = (file: string, severity: "high" | "medium") => ({ ruleId: "M4-VULN", module: "deps" as const, severity, file, line: 1, evidence: "", message: "", fixable: false, context: "source" as const });
    expect(score([vuln("a/package.json", "high"), vuln("b/package.json", "high"), vuln("c/requirements.txt", "medium")])).toEqual({ score: 80, verdict: "CAUTION" });
  });
});

describe("audit #4 regressions (M4)", () => {
  it("R-45: unpinned and npm:-aliased dependencies are still checked for typosquats", () => {
    const pkg = file("package.json", JSON.stringify({ dependencies: { lodahs: "latest", axois: "*", safe: "npm:expresss@1.0.0" } }, null, 2));
    expect(typosquat.detect(pkg).map((f) => f.evidence)).toEqual(["lodahs ≈ lodash", "axois ≈ axios", "expresss ≈ express"]);
    expect(typosquat.detect(file("requirements.txt", "reqeusts\n")).map((f) => f.evidence)).toEqual(["reqeusts ≈ requests"]);
  });
  it("R-46: extras do not close the pyproject dependency list early", () => {
    const text = '[project]\ndependencies = [\n  "uvicorn[standard]==0.20.0",\n  "requests==2.19.0",\n]\n';
    expect(parseManifest(file("pyproject.toml", text)).map((d) => d.name)).toEqual(["uvicorn", "requests"]);
  });
  it("R-47: hash-pinned requirements, reversed ranges and lockfile aliases", () => {
    const req = "requests==2.19.0 \\\n    --hash=sha256:abcdef\nurllib3==1.25.0 --hash=sha256:123456\nflask<2.0.0,>=1.0.0\n";
    expect(parseManifest(file("requirements.txt", req)).map((d) => [d.name, d.version, d.line])).toEqual([["requests", "2.19.0", 1], ["urllib3", "1.25.0", 3], ["flask", "1.0.0", 4]]);
    const lock = { packages: { "node_modules/my-safe-name": { name: "lodash", version: "4.17.4" } } };
    expect(parseManifest(file("package-lock.json", JSON.stringify(lock))).map((d) => d.name)).toEqual(["lodash"]);
  });
  it("R-48: a known-malicious package is critical whatever its version spec", async () => {
    const osv = fakeOsv({ "npm:evil-pkg@1.0.0": [{ id: "MAL-2025-1234", severity: null }] });
    const { findings } = await vulnFindings([file("docs/package.json", JSON.stringify({ devDependencies: { "evil-pkg": "^1.0.0" } }))], osv);
    expect(findings.map((f) => [f.ruleId, f.severity, f.module])).toEqual([["M4-MALWARE", "critical", "install"]]);
    // R-60: so the repo gets "Do not install" and no patches.
    expect(doNotInstall(findings.map((f) => ({ ...f, context: "source" as const })))).toBe(true);
  });
  it("R-49: an exact pin elsewhere still gets severity details", async () => {
    const osv = fakeOsv({ "npm:lodash@4.17.4": [{ id: "GHSA-1", severity: "critical" }] });
    const files = [file("package.json", JSON.stringify({ dependencies: { lodash: "4.17.4" } })), file("other/package.json", JSON.stringify({ dependencies: { lodash: "^4.17.4" } }))];
    const { findings } = await vulnFindings(files, osv);
    expect(findings.map((f) => [f.file, f.severity])).toEqual([["package.json", "high"], ["other/package.json", "low"]]);
  });
  it("R-52: truncated results become a note", async () => {
    const osv: OsvClient = { query: async (p) => ({ ids: p.map(() => []), truncated: 2 }), advisory: async () => null };
    const { notes } = await vulnFindings([file("package.json", JSON.stringify({ dependencies: { a: "1.0.0" } }))], osv);
    expect(notes).toEqual(["OSV returned partial results for 2 package(s); some advisories may be missing."]);
  });
});
