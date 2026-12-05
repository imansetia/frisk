# Implementation Plan

- [ ] 1. Write bug condition exploration test
  - **Property 1: Bug Condition** - UTF-8 BOM-prefixed JSON is scanned like the same file without a BOM
  - **CRITICAL**: This test MUST FAIL on unfixed code - failure confirms the bug exists
  - **DO NOT attempt to fix the test or the code when it fails**
  - **NOTE**: This test encodes the expected behavior - it will validate the fix when it passes after implementation
  - **GOAL**: Surface counterexamples that demonstrate the bug exists
  - **Scoped PBT Approach**: The bug is deterministic, so scope the property to the concrete failing inputs: `package.json`, `.mcp.json`, `.claude/settings.json` and a lockfile, each prefixed with EF BB BF
  - Bug Condition from design: `isBugCondition(X)` = `X.bytes[0..2] = EF BB BF AND isJsonConsumedByRule(X.path)`
  - Build `SourceFile`s with `toSourceFile(path, Buffer.concat([BOM, bytes]))` and run the rules, then run `scan <dir> --offline --json` on a temp directory
  - Assert Expected Behavior: findings, score and verdict of `BOM + bytes` equal those of `bytes`
  - Cases: `curl ... | sh` postinstall hook (`M1-HOOK-REMOTE-EXEC`, DANGEROUS 60); `fixtures/bad-mcp-config/.mcp.json` (six M2 findings, DANGEROUS 24); `fixtures/bad-mcp-config/.claude/settings.json` (three `M2-CLAUDE-ALLOW-ALL`, CAUTION 80); hook target under `dist/` promoted by `entryPoints()`; `lineOfPath` returning a non-null span
  - Put the test in a new file under `packages/frisk/test/`; do not edit files under `packages/frisk/src/`
  - Run the test on UNFIXED code
  - **EXPECTED OUTCOME**: Test FAILS (this is correct - it proves the bug exists)
  - Document counterexamples (e.g. "BOM + postinstall curl hook returns SAFE 100 with no findings", "`readPackage` returns null", "`spans` throws unexpected token")
  - Mark task complete when the test is written, run, and the failure is documented
  - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5_

- [ ] 2. Write preservation property tests (BEFORE implementing fix)
  - **Property 2: Preservation** - Files without a UTF-8 BOM behave as before
  - **IMPORTANT**: Follow observation-first methodology
  - Non-bug condition: first three bytes are not EF BB BF (plain UTF-8, UTF-16 with FF FE or FE FF, U+FEFF after offset 0, malformed JSON, binary, oversized)
  - Observe on UNFIXED code and record: findings, line numbers, score and verdict for every directory in `fixtures/`
  - Observe on UNFIXED code: UTF-16 LE/BE files with a BOM decode to the expected text
  - Observe on UNFIXED code: malformed JSON without a BOM gives null or `[]` and no crash
  - Observe on UNFIXED code: U+FEFF at offset 1 or later is reported by `agent/unicode.ts`
  - Observe on UNFIXED code: a NUL byte in the first 8 KB skips the file, and an oversized security-relevant file raises `CORE-OVERSIZED`
  - Write property-based tests (fast-check or the generator already used in `packages/frisk/test/`): for random valid JSON objects and random non-BOM content, `toSourceFile` output and scan results equal the recorded behavior; include BOM-like prefixes (EF BB only, EF BB BF at offset 1) as non-bug inputs
  - Run tests on UNFIXED code
  - **EXPECTED OUTCOME**: Tests PASS (this confirms baseline behavior to preserve)
  - Mark task complete when tests are written, run, and passing on unfixed code
  - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6_

- [ ] 3. Fix for UTF-8 BOM JSON bypass

  - [ ] 3.1 Implement the fix
    - In `packages/frisk/src/core/vfs.ts`, `toSourceFile`, non-UTF-16 branch: if `data[0] === 0xef && data[1] === 0xbb && data[2] === 0xbf`, decode `data.subarray(3)`; otherwise decode `data` as before
    - Strip only at offset 0 so a mid-file U+FEFF is still reported
    - Keep the NUL-byte binary check on the original bytes
    - Do not change `readPackage`, `parseJsonc`, `manifests.ts` or `json.ts`
    - _Bug_Condition: isBugCondition(input) where input.bytes[0..2] = EF BB BF AND isJsonConsumedByRule(input.path)_
    - _Expected_Behavior: findings, score and verdict of scan'(X) equal those of scan'(stripBom(X))_
    - _Preservation: files whose first three bytes are not EF BB BF scan identically (UTF-16, malformed JSON, mid-file U+FEFF, binary and oversized skipping)_
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 3.1, 3.2, 3.3, 3.4, 3.5_

  - [ ] 3.2 Verify bug condition exploration test now passes
    - **Property 1: Expected Behavior** - UTF-8 BOM-prefixed JSON is scanned like the same file without a BOM
    - **IMPORTANT**: Re-run the SAME test from task 1 - do NOT write a new test
    - The test from task 1 encodes the expected behavior
    - **EXPECTED OUTCOME**: Test PASSES (confirms bug is fixed)
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5_

  - [ ] 3.3 Verify preservation tests still pass
    - **Property 2: Preservation** - Files without a UTF-8 BOM behave as before
    - **IMPORTANT**: Re-run the SAME tests from task 2 - do NOT write new tests
    - **EXPECTED OUTCOME**: Tests PASS (confirms no regressions)
    - Confirm `fixtures/` scores and verdicts and `eval/` expectations are unchanged

  - [ ] 3.4 Verify patch/index.ts diff risk for BOM files
    - Risk from design: `packages/frisk/src/core/patch/index.ts:53-55` builds the diff with `createTwoFilesPatch(..., file.text, result.text)`. After the fix, `file.text` has no leading U+FEFF, so a hunk touching line 1 shows the line without the BOM, while the file on disk still has EF BB BF
    - Verification only. Do not edit `patch/index.ts` or any file under `packages/frisk/src/` in this task
    - Create a temp directory with BOM-prefixed files whose fixable finding sits on line 1 (single-line minified JSON such as `{"mcpServers":{...}}` and a one-line `package.json`), and files where the finding sits after line 1
    - Generate the patch through the `patch` function and the CLI (`scan <dir> --offline --json` and the patch output path)
    - Run `git init` in the temp directory, commit the BOM file, and run `git apply --check` with the generated diff
    - Record for each case: hunk touches line 1 (yes/no), `git apply --check` result, and whether the diff content shows the BOM
    - Compare with the same file without a BOM; the diffs must be identical
    - Decide and write down the outcome in the spec directory (for example `.kiro/specs/project-bug-investigation/patch-risk.md`):
      - If every case applies cleanly: accept the current behavior
      - If a line-1 hunk fails to apply: propose a follow-up (keep the BOM out of the diff context, or re-add U+FEFF to the first line of both diff sides) and ask the user before changing source
    - Add a regression test under `packages/frisk/test/` only for the cases that pass; an expected-failing case stays documented in `patch-risk.md`
    - _Requirements: 2.5_

- [ ] 4. Checkpoint - Ensure all tests pass
  - Run `npx vitest run` and `tsc --noEmit`
  - Ensure all tests pass, ask the user if questions arise
  - If `serve.test.ts` "explains bad input" times out under parallel load, re-run that file alone; it is a known load flake outside this fix
