# Review findings

Auditors append findings here (format in `docs/AUDIT.md`). The builder updates `Status` to `fixed (<commit>)` or
`declined: <reason>`.


## Audit #1 — Irisan 1 (fondasi)

### R-1 [high] `zero-execution.test.ts` can be bypassed by multiple code-execution primitives and non-`.ts` files
- Where: packages/frisk/test/zero-execution.test.ts:6-22
- Scenario: Adding `Function("return process")()` (without `new`), indirect eval `(0, eval)("...")`, `import { createRequire } from "node:module"`, `WebAssembly.instantiate(...)`, `process.dlopen(...)`, commented calls like `import/* */(p)` / `eval/* */(s)`, or placing code in a `.mts`/`.js`/`.mjs` file under `src/` → `zero-execution.test.ts` passes with 0 violations (expected: test fails on any dynamic code-execution/loading primitive or non-`.ts` executable source in `src/`).
- Suggestion: Scan all JS/TS extensions (`.ts`, `.mts`, `.cts`, `.js`, `.mjs`, `.cjs`), forbid `node:module`, `node:inspector`, `WebAssembly`, `process.dlopen`, bare `Function(`, and indirect `eval`, and parse the AST via the TypeScript compiler API instead of fragile regexes.
- Status: fixed (uncommitted): guard now scans all .[cm][jt]sx? files, strips comments, and also bans `Function(`, any `eval`, `node:module`/`inspector`/`wasi`/`repl`, `WebAssembly`, `dlopen`, `.binding(` and fs write calls. AST part declined for now: TypeScript 7 ships no JS compiler API and a parser dependency needs owner approval; revisit in Irisan 2 when rule files hold patterns like `/eval\(/`.

### R-2 [critical] URL path traversal in `parseGitHubUrl` / `fetchGitHub` redirects fetch to an arbitrary GitHub repository
- Where: packages/frisk/src/core/fetch/tarball.ts:15-26
- Scenario: `node packages/frisk/dist/cli/index.js scan "https://github.com/does-not-exist-xyz/fake#../../../sindresorhus/slugify/tar.gz/HEAD"` → `parseGitHubUrl` allows `..` in `owner`/`repo`/`ref`, `encodeURIComponent("..")` remains `".."`, `fetch()` normalizes the URL to `https://codeload.github.com/sindresorhus/slugify/tar.gz/HEAD`, downloads `slugify` (13 files), and exits 0 with `SAFE 100/100` under the fake repo target (expected: reject `.`/`..` segments and return exit code 2).
- Suggestion: Reject `owner`/`repo` equal to `.` or `..`, reject any `ref` containing `.` or `..` path segments (or `?`/whitespace), and assert `new URL(url).pathname` starts with `/${owner}/${repo}/tar.gz/`.
- Status: fixed (uncommitted): `.`/`..`/empty segments rejected in owner, repo and ref; fetch URL pathname asserted to stay under `/{owner}/{repo}/tar.gz/`.

### R-3 [critical] Gzip bombs and entry-flood tarballs bypass `maxTotalBytes` and `maxFiles`
- Where: packages/frisk/src/core/fetch/tarball.ts:47-67
- Scenario: (1) A 10 KB `.tar.gz` with one tiny file plus 10.24 MB of zero padding passes `readTarball(..., { maxTotalBytes: 1000 })` without error because `expanded` only sums `header.size` of `type === "file"` entries and never meters `createGunzip()` output (a 50 MB archive of zeros decompresses to ~50 GB). (2) A 21 KB `.tar.gz` with 3,000 `directory` entries (~1.5 MB uncompressed) or 500 `node_modules/` entries passes `maxFiles: 10` and `maxTotalBytes: 1000` (expected: abort once actual decompressed bytes exceed `maxTotalBytes` or total tar entries exceed a hard cap).
- Suggestion: Insert a `Transform` byte counter directly after `createGunzip()` in `pipeline(...)` to enforce `maxTotalBytes` on real decompressed bytes, and cap total tar entries (including directories, symlinks, and skipped files).
- Status: fixed (uncommitted): byte limit now meters gunzip output, which also bounds zero padding and directory/skipped-entry floods (each tar entry costs ≥512 decompressed bytes). No separate entry cap: skipped entries are not stored, so the byte cap already bounds work.

### R-4 [high] `toSourceFile` NUL-byte check lets executable JS and UTF-16 text files evade scanning
- Where: packages/frisk/src/core/vfs.ts:29-32
- Scenario: (1) A `.js` file starting with `// \x00 comment\nconsole.log("NUL_JS_EXECUTED")` executes normally under Node (`node nul.js`), yet `toSourceFile` returns `null` and silently drops it as binary. (2) Any UTF-16LE/BE text file (e.g. Windows-authored `package.json`, `SKILL.md`, `.ps1` with BOM `FF FE`) contains `0x00` bytes and is silently skipped (expected: UTF-16 BOM text files are decoded, and executable script/config/agent files are never silently dropped due to an embedded NUL byte).
- Suggestion: Decode UTF-16LE/BE BOM text files; for known text/script/config/agent extensions and filenames, strip/flag embedded NUL bytes instead of returning `null`.
- Status: fixed (uncommitted): known script/config extensions, shebang files and UTF-16 BOM files are always read as text (UTF-16 decoded).

### R-5 [high] `readTarball` strips the top folder before `isUnsafePath`, fails to normalize `./` and `\`, and misses Windows UNC paths
- Where: packages/frisk/src/core/fetch/tarball.ts:61-62, packages/frisk/src/core/vfs.ts:19-20
- Scenario: Tarball entries `"/etc/passwd"` and `"../escaped.js"` have their first segment removed by `header.name.split("/").slice(1).join("/")` before `isUnsafePath` runs, yielding accepted files `"etc/passwd"` and `"escaped.js"`. Entry `"r/./package.json"` becomes `"./package.json"` (breaking exact/prefix rule matchers). Backslash entries `"r/node_modules\\x.js"`, `"r/test\\evil.js"`, and `"r/\\\\server\\share\\a.js"` are not normalized and `isUnsafePath("\\\\server\\share\\a.js")` returns `false` (expected: reject unsafe raw paths before stripping, normalize `\` to `/` and collapse `./`, and reject leading `\`/UNC paths).
- Suggestion: Call `isUnsafePath(header.name)` before stripping the top folder, reject paths starting with `\`, normalize `\` to `/` and collapse `./` segments via `posix.normalize`, and re-check safety afterward.
- Status: fixed (uncommitted): raw tar name checked before stripping, remainder `posix.normalize`d and re-checked, leading `\`/UNC rejected. Backslashes are deliberately NOT turned into `/`: `test\evil.js` would then be classified as test and downgraded, which helps the attacker.

### R-6 [high] `fetchGitHub` has no network/stream timeout and leaks the response body on oversized `content-length`
- Where: packages/frisk/src/core/fetch/tarball.ts:26-30
- Scenario: A stalled or trickling HTTP response hangs `fetchGitHub` / `readTarball` indefinitely because neither `fetch()` nor stream consumption has an `AbortSignal.timeout` or idle timeout. When `content-length > limits.maxArchiveBytes` on line 29, it throws without calling `res.body.cancel()` (leaking the open connection) and hardcodes `"50 MB"` instead of using `limits.maxArchiveBytes` (expected: abort stalled transfers after a bounded timeout and cancel `res.body` before throwing).
- Suggestion: Attach an `AbortSignal.timeout` / `AbortController` spanning both fetch and tarball streaming, call `await res.body.cancel()` before throwing on oversized `content-length`, and report the configured limit.
- Status: fixed (uncommitted): `AbortSignal.timeout(60s)` covers fetch and body streaming; body cancelled before throwing on oversized content-length; message uses the configured limit.

### R-7 [high] `readLocal` ignores `maxTotalBytes`, follows symlink/junction roots, and lacks depth or total-entry limits
- Where: packages/frisk/src/core/fetch/local.ts:7-32
- Scenario: (1) Calling `readLocal(dir, { ...LIMITS, maxTotalBytes: 50_000 })` on 10 × 20 KB files loads all 200 KB without error (at defaults, 20,000 × 1 MB files can consume 20 GB+ RAM). (2) Passing a Windows directory junction (or POSIX symlink) as `root` follows it via `stat(root)` on line 8 and reads files outside the target directory. (3) `walk()` has no recursion depth cap and does not cap total skipped entries (expected: enforce `maxTotalBytes`, reject symlink/junction roots via `lstat`, and cap depth and total visited entries).
- Suggestion: Track cumulative bytes against `limits.maxTotalBytes` (and total visited entries) in `readLocal`, replace `stat` with `lstat` on `root` and entries so symlink/junction roots are rejected, and enforce a max directory depth.
- Status: partly fixed (uncommitted): `readLocal` enforces `maxTotalBytes`. Declined: following a symlinked/junction root is intended (the user chose that path explicitly, like `ls link/`); depth/entry caps not added because a local folder is the user's own disk and path length already bounds depth.

### R-8 [medium] Case-sensitive directory regexes in `vfs.ts` fail on uppercase folders on Windows/macOS
- Where: packages/frisk/src/core/vfs.ts:13-15
- Scenario: Scanning a local folder on Windows containing `NODE_MODULES/evil/a.js` and `DIST/a.js` enters `NODE_MODULES/` instead of skipping it and classifies `DIST/a.js` as `source` instead of `generated` (expected: skip `node_modules`/`.git` and classify `dist`/`test` case-insensitively).
- Suggestion: Add the case-insensitive (`i`) flag to `SKIP_DIR`, `GENERATED`, and `TEST` in `vfs.ts`.
- Status: fixed (uncommitted): `i` flag on SKIP_DIR, GENERATED and TEST.

### R-9 [high] Unconditional `generated`/`test` downgrade lets attackers turn `high` payloads into `SAFE` and `critical` backdoors into `CAUTION`
- Where: packages/frisk/src/core/scan.ts:16-20, packages/frisk/src/core/vfs.ts:14-15
- Scenario: (1) A `high` threat (e.g. `M1-PIPE-SHELL`) placed in `build/install.sh` or `examples/setup.py` is downgraded to `medium` → `score: 92, verdict: "SAFE"` (exit 0). (2) A `critical` backdoor (e.g. `M1-EXFIL`) placed in `dist/setup.js` (or `dist/index.js`, the actual npm `main`/`bin` entry point) or `test/setup.js` is downgraded to `high` → `score: 80, verdict: "CAUTION"` (exit 0); even two distinct `critical` backdoors in `test/setup.js` yield `score: 60, verdict: "CAUTION"` (exit 0). `scanFiles` has no opt-out mechanism for hook-referenced files as required by SPEC §3.3 (expected: active backdoors in `dist/` or hook-referenced files must stay `critical` / `DANGEROUS`).
- Suggestion: Allow rules or cross-file resolution in `scanFiles` to preserve full severity on hook/entry-point targets and security-critical files, and avoid blindly downgrading `critical`/`high` execution threats in `dist/`/`build/`.
- Status: accepted, deferred to Irisan 2 (M1): there are no rules yet to exercise it. M1 resolves files referenced by install hooks and `package.json` main/bin and scans them at full severity regardless of folder.

### R-10 [medium] Oversized (`> 1 MB`) manifest/config/agent files are silently dropped, yielding `SAFE 100/100`
- Where: packages/frisk/src/core/fetch/tarball.ts:62-66, packages/frisk/src/core/fetch/local.ts:21-24
- Scenario: Padding `package.json`, `setup.py`, `SKILL.md`, or `.github/workflows/ci.yml` past 1 MB with whitespace/comments causes both fetchers to silently skip it (`skipped++`), resulting in `score: 100, verdict: "SAFE"` with zero findings (expected: skipping an oversized manifest/workflow/agent config should raise a finding or scan a bounded prefix/suffix).
- Suggestion: Track oversized skipped paths in `Loaded` and emit a warning/finding when any manifest, workflow, or AI-agent config file exceeds `maxFileBytes`.
- Status: fixed (uncommitted): oversized manifests/workflows/agent configs produce a `CORE-OVERSIZED` high finding (CAUTION at minimum).

### R-11 [medium] Per-`(ruleId, file)` deduplication collapses all same-rule findings in a single lockfile/config into one penalty
- Where: packages/frisk/src/core/score.ts:7-12
- Scenario: 10 distinct `high` CVEs (`M4-VULN`) reported in `package-lock.json` (or 5 distinct `M2-INLINE-SECRET` keys in `mcp.json`) share `(ruleId, file)` and collapse to a single −20 penalty → `score: 80, verdict: "CAUTION"`, whereas 3 `high` findings across 3 files yield `score: 40, verdict: "DANGEROUS"` (expected: distinct vulnerabilities/secrets in one manifest should accumulate appropriately).
- Suggestion: Support an optional per-finding dedup key (e.g. package/CVE ID or secret/rule target) so multi-entry manifest rules like `M4-VULN` do not collapse all distinct issues into one penalty.
- Status: deferred to Irisan 4 (M4): changing dedup changes scoring, which needs owner approval (SPEC §13). Plan: optional per-finding dedup key (e.g. package+CVE) for multi-entry manifest rules.

### R-12 [medium] GitHub URLs with query strings, uppercase scheme/host, or unsupported paths fall through to `readLocal` with `ENOENT`
- Where: packages/frisk/src/core/fetch/tarball.ts:15-21, packages/frisk/src/core/scan.ts:28-29
- Scenario: Running `friskr scan "https://github.com/sindresorhus/slugify?tab=readme-ov-file"` or `"HTTPS://GitHub.com/sindresorhus/slugify"` returns `null` from `parseGitHubUrl`, falls through to `readLocal`, and fails with `ENOENT: no such file or directory, stat '...\https:\github.com\...'` (expected: accept case-insensitive host/scheme and ignore `?query` params on valid GitHub URLs; reject other `http(s)://` URLs with a clear unsupported-URL error).
- Suggestion: Make scheme/host matching case-insensitive and allow optional `?query` before `#ref`; in `scan.ts`, throw an explicit URL error if `target` starts with `http://` or `https://` and `parseGitHubUrl` returns `null`.
- Status: fixed (uncommitted): case-insensitive scheme/host, `?query` ignored; any other `scheme://` target now errors with "Unsupported or invalid URL" (exit 2) instead of ENOENT.

### R-13 [low] CLI `--fail-under` treats empty/whitespace strings as `0` and silently ignores extra positional arguments
- Where: packages/frisk/src/cli/index.ts:24-30
- Scenario: (1) `friskr scan . --fail-under=` or `friskr scan . --fail-under "   "` parses `Number("") === 0` and exits `0` instead of `2`. (2) `friskr scan . https://github.com/does-not-exist/nope` silently ignores the second positional argument and exits `0` (expected: exit `2` on blank `--fail-under` or unexpected positional arguments).
- Suggestion: Check `values["fail-under"].trim() !== ""` before `Number(...)` and return exit `2` if `positionals.length > 2`.
- Status: fixed (uncommitted): blank `--fail-under` and extra positionals exit 2.

### Summary
- Build & checks: `npm install`, `npm test` (40/40 passed), `npm run typecheck`, and `npm run build` all exited 0.
- CLI smoke tests: all 4 required invocations behaved as expected (`slugify` exit 0, local `--json` exit 0, nonexistent repo exit 2, `--fail-under abc` exit 2).
- Zero-execution: `packages/frisk/src/**` currently contains no code-execution, dynamic-import, install, or disk-write paths; 1 high finding on `test/zero-execution.test.ts` bypasses (R-1).
- Findings logged: 13 total — 2 critical (R-2, R-3), 6 high (R-1, R-4, R-5, R-6, R-7, R-9), 4 medium (R-8, R-10, R-11, R-12), 1 low (R-13).