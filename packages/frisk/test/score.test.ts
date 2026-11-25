import { describe, expect, it } from "vitest";
import { score } from "../src/core/score.js";
import type { Finding, Severity } from "../src/core/types.js";

const f = (severity: Severity, ruleId = "R", file = "a.js"): Finding => ({
  ruleId, module: "install", severity, file, line: 1, evidence: "", message: "", fixable: false, context: "source",
});

describe("score", () => {
  it("no findings is SAFE 100", () => expect(score([])).toEqual({ score: 100, verdict: "SAFE" }));
  it("one critical is DANGEROUS even though score is 60", () =>
    expect(score([f("critical")])).toEqual({ score: 60, verdict: "DANGEROUS" }));
  it("any high is at least CAUTION", () => expect(score([f("high")])).toEqual({ score: 80, verdict: "CAUTION" }));
  it("mediums add up into CAUTION", () =>
    expect(score([f("medium", "A"), f("medium", "B"), f("medium", "C")]).verdict).toBe("CAUTION"));
  it("score below 50 is DANGEROUS without critical", () =>
    expect(score([f("high", "A"), f("high", "B"), f("high", "C")])).toEqual({ score: 40, verdict: "DANGEROUS" }));
  it("same rule in same file counts once", () => expect(score([f("medium"), f("medium")]).score).toBe(92));
  it("same rule in different files counts twice", () =>
    expect(score([f("medium", "R", "a"), f("medium", "R", "b")]).score).toBe(84));
  it("never goes below 0", () => expect(score(["A", "B", "C"].map((id) => f("critical", id))).score).toBe(0));
});
