# Panduan audit (untuk auditor: Antigravity atau Kiro)

Salin prompt di bawah ke auditor (Antigravity sampai audit #6b, Kiro mulai audit #7) dengan folder repo ini terbuka. Ganti `<IRISAN>` dengan baris di `docs/CHANGELOG.md`
yang sedang diaudit.

---

You are auditing **Frisk**, a zero-execution security scanner for GitHub repos and AI-agent configs.
Read `SPEC.md` first, then the code changed in `<IRISAN>` (see `docs/CHANGELOG.md`).

Rules for you:
- **Do not edit any code.** Report findings only, appended to `docs/REVIEW.md` in the format below.
- Run `npm install`, `npm test`, `npm run typecheck`, and `npm run build` and report any failure.
- Every finding needs a concrete scenario (input → wrong result). No style nitpicks.
- When done, commit **only** `docs/REVIEW.md` with the repo's existing git identity (do not change git config), message
  `Audit #<n>: <k> findings for <IRISAN>`, ending with your own trailer `Co-Authored-By: <your name> <your email>`.
  Do not push, amend, or touch other files.

Audit questions, in priority order:
1. **Zero-execution promise.** Is there any path where Frisk executes, imports, installs, or writes to disk content from the
   scanned repo? (Check `src/`, and whether `test/zero-execution.test.ts` could be bypassed.)
2. **Fetcher safety.** Can a malicious tarball or local folder cause: path traversal, symlink following, memory blow-up
   (gzip bomb, huge file count), hang, or crash with an unhelpful error?
3. **Missed threats.** For the rules in scope, write real-world attack variants that would NOT be detected.
4. **False positives.** Name legitimate, common code/config that WOULD be flagged wrongly.
5. **Scoring & verdict.** Any input where the verdict is misleading (e.g. a real backdoor ending up SAFE/CAUTION)?
6. **Correctness.** Bugs, unhandled edge cases, wrong exit codes, untested branches.

Finding format (append to `docs/REVIEW.md`):

```
### R-<n> [critical|high|medium|low] <short title>
- Where: path/to/file.ts:line
- Scenario: <input> → <what happens> (expected: <what should happen>)
- Suggestion: <one or two lines>
- Status: open
```
