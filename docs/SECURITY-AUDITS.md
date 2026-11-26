# Frisk Security Audits Summary (Audits #1–#3)

Independent adversarial security audits performed by Antigravity (Gemini) against the Frisk codebase built by Claude Code (`SPEC.md` §15–§17). All findings, statuses, and counts below are taken directly from [`docs/REVIEW.md`](./REVIEW.md), [`docs/CHANGELOG.md`](./CHANGELOG.md), and [`SPEC.md`](./SPEC.md).

## 1. Audit Method

Frisk is developed in vertical slices with an explicit separation of duties: the builder implements features and fixes, while the auditor never edits source code, tests, fixtures, or specs — findings are appended only to `docs/REVIEW.md`.

Each audit followed the same procedure:
1. **Build and test verification:** ran `npm install`, `npm test`, `npm run typecheck`, and `npm run build` (test suite grew from 40 tests at Audit #1 to 91 at Audit #2, 168 at Audit #3, and 208 after Audit #3 fixes).
2. **CLI smoke tests:** executed the compiled CLI against clean and malicious fixtures, nonexistent URLs, invalid flags, and `--patch` unified diff output, verifying exit codes (`0` ok, `1` DANGEROUS/below threshold, `2` error).
3. **Throwaway PoCs outside the repo:** every finding was backed by a concrete, reproducible exploit or false-positive test run in a temporary directory outside the repository (e.g., crafted `.tar.gz` archives, Windows junctions, syntax-evasion payloads, and malformed JSONC configs).
4. **Public-repo false-positive scans:** scanned real public repositories (including `modelcontextprotocol/typescript-sdk`, `modelcontextprotocol/inspector`, `anthropics/anthropic-sdk-typescript`, `punkpeye/awesome-mcp-servers`, `upstash/context7`, and `obra/superpowers` in Audit #3; plus builder evals across `express`, `vite`, `react`, `claude-code`, `codex`, and others) to verify legitimate projects remain `SAFE`.

## 2. Totals and Deferred Findings

| Audit | Scope | Critical | High | Medium | Low | Total | Status |
|---|---|---:|---:|---:|---:|---:|---|
| Audit #1 | Irisan 1 — foundation (fetchers, VFS, scoring, CLI) | 2 | 6 | 4 | 1 | 13 | 11 fixed (`448768e`, `8c4b119`), 1 partly fixed (`448768e`), 1 deferred |
| Audit #2 | Irisan 2 — M1 install-time attack & backdoor rules | 2 | 11 | 1 | 1 | 15 | 15 fixed (`0f5a4b2`) |
| Audit #3 | Irisan 3 — M2 AI agent & MCP rules + patcher | 1 | 9 | 3 | 1 | 14 | 14 fixed (`a7a5b43`) |
| **Total** | **R-1 to R-42** | **5** | **26** | **8** | **3** | **42** | **40 fixed, 1 partly fixed, 1 deferred** |

**Deferred or partly declined items:**
- **R-11 (medium, deferred to Irisan 4 / M4):** Per-`(ruleId, file)` score deduplication collapses multiple distinct findings of the same rule inside one lockfile or config (e.g., multiple CVEs in `package-lock.json`) into a single penalty. Deferred because changing scoring requires owner approval (`SPEC.md` §14); planned via an optional per-finding deduplication key in M4.
- **R-7 (high, partly fixed in `448768e`):** `readLocal` now enforces `maxTotalBytes`. Following an explicitly passed symlink/junction root and omitting local recursion depth/entry caps were declined because local scans target the user's own filesystem path explicitly and OS path length already bounds depth.
- **R-9 (high, originally deferred from Audit #1 → closed in Irisan 2 `8c4b119`):** Unconditional severity downgrade on `generated`/`test` paths was deferred until M1 rules existed, then resolved via `entryPoints` resolution (and extended to active agent directories in `a7a5b43`).
- *(Non-finding deferral from `CHANGELOG.md`: CLI `--write` on-disk patch application remains deferred pending owner decision because the zero-execution guard prohibits disk writes in `src/`.)*

## 3. Findings by Audit

### Audit #1 — Irisan 1 (Foundation)

| ID | Severity | Short title | Status |
|---|---|---|---|
| R-1 | high | `zero-execution.test.ts` bypassed by extra primitives & non-`.ts` files | fixed (`448768e`; AST parser part declined for now) |
| R-2 | critical | URL path traversal in `parseGitHubUrl`/`fetchGitHub` redirects to arbitrary repo | fixed (`448768e`) |
| R-3 | critical | Gzip bombs and entry-flood tarballs bypass `maxTotalBytes` and `maxFiles` | fixed (`448768e`) |
| R-4 | high | `toSourceFile` NUL-byte check drops executable JS and UTF-16 text files | fixed (`448768e`) |
| R-5 | high | `readTarball` strips top folder before `isUnsafePath`, misses `./` and UNC paths | fixed (`448768e`) |
| R-6 | high | `fetchGitHub` lacks timeout and leaks response body on oversized `content-length` | fixed (`448768e`) |
| R-7 | high | `readLocal` ignores `maxTotalBytes`, follows symlink/junction root, no depth cap | partly fixed (`448768e`; root symlink & depth/entry caps declined) |
| R-8 | medium | Case-sensitive directory regexes in `vfs.ts` fail on uppercase folders | fixed (`448768e`) |
| R-9 | high | Unconditional `generated`/`test` downgrade turns `high` into SAFE and `critical` into CAUTION | deferred to Irisan 2; closed in `8c4b119` |
| R-10 | medium | Oversized (> 1 MB) manifests/workflows/agent configs silently dropped as SAFE | fixed (`448768e`) |
| R-11 | medium | Per-`(ruleId, file)` dedup collapses all same-rule hits in one lockfile/config | deferred to Irisan 4 (M4) |
| R-12 | medium | GitHub URLs with query strings or uppercase host fall through to `readLocal` ENOENT | fixed (`448768e`) |
| R-13 | low | CLI `--fail-under` treats blank string as `0` and ignores extra positional args | fixed (`448768e`) |

### Audit #2 — Irisan 2 (M1 Install-Time Attack & Backdoor)

| ID | Severity | Short title | Status |
|---|---|---|---|
| R-14 | high | `zero-execution.test.ts` tokenizer bypassed by `${...}` templates & commented imports | fixed (`0f5a4b2`) |
| R-15 | critical | `isComment` treats `/* */ ... /* */` lines and Python `//` floor-div as comments | fixed (`0f5a4b2`) |
| R-16 | critical | `M1-HOOK-REMOTE-EXEC` bypassed via `npm run <script>` indirection (incl. `npm run build`) | fixed (`0f5a4b2`) |
| R-17 | high | `M1-HOOK-REMOTE-EXEC` misses `npx -y`, PowerShell `-e`, and `node -e` with `Function` | fixed (`0f5a4b2`) |
| R-18 | high | Extensionless shebang scripts (`bin/cli`, `scripts/setup`) skipped by all M1 code rules | fixed (`0f5a4b2`) |
| R-19 | high | `entryPoints()` misses `exports`, `module`, and extensionless hook targets | fixed (`0f5a4b2`) |
| R-20 | high | Padding a hook-referenced script (`dist/setup.js`) > 1 MB silently skips it (SAFE 98) | fixed (`0f5a4b2`) |
| R-21 | high | `M1-OBFUSCATED-EVAL` bypassed by variable indirection and Python `b"..."` literals | fixed (`0f5a4b2`) |
| R-22 | high | `M1-EXFIL` misses async `readFile(".env")` (`readFileSync?` typo), multi-line reads, direct `process.env` | fixed (`0f5a4b2`) |
| R-23 | high | `M1-PY-SETUP-EXEC` bypassed by `from os import system`, list `subprocess`, `http.client`, `exec(resp.read())` | fixed (`0f5a4b2`) |
| R-24 | high | `M1-PIPE-SHELL` misses `bash <(curl ...)`, `/bin/bash`, `\| python3`, `\` continuations | fixed (`0f5a4b2`) |
| R-25 | high | `M1-VSCODE-AUTORUN` bypassed by multiline JSON, `\u004f` escapes, and JSONC comments | fixed (`0f5a4b2`) |
| R-26 | high | False positives (DANGEROUS): `RegExp.exec()` and commented `eval()`/`fetch()` trigger M1 | fixed (`0f5a4b2`) |
| R-27 | medium | False positive (DANGEROUS): `echo` docs/funding URL in install hook triggers `M1-HOOK-REMOTE-EXEC` | fixed (`0f5a4b2`) |
| R-28 | low | `M1-EXFIL-ENDPOINT` misses versioned Discord webhook URLs (`api/v10/webhooks/`) | fixed (`0f5a4b2`) |

### Audit #3 — Irisan 3 (M2 AI Agent & MCP + Patcher)

| ID | Severity | Short title | Status |
|---|---|---|---|
| R-29 | high | `MCP_CONFIG` misses `.vscode/settings.json`, `.zed/settings.json`, `.claude.json`, `mcp_config.json` | fixed (`a7a5b43`) |
| R-30 | high | MCP rules miss full-path `npx`, `npm exec`, range specs, `node -e`/`python -c`, `args` secrets, roots | fixed (`a7a5b43`) |
| R-31 | high | `M2-CLAUDE-ALLOW-ALL` misses `apiKeyHelper`, `env` hijacking, `additionalDirectories`, HTTP hooks, `Bash(sh *)` | fixed (`a7a5b43`) |
| R-32 | high | `U+200D` (ZWJ) and `U+00AD` evade `M2-ZERO-WIDTH` and break phrase rules; `M2-BIDI` skips `package.json`/workflows | fixed (`a7a5b43`) |
| R-33 | high | `M2-HIDDEN-HTML`/instruction rules bypassed by `TODO:` prefix, `<details>`, line wraps, `.aws/credentials` | fixed (`a7a5b43`) |
| R-34 | high | False positive (CAUTION + broken patch): `M2-INLINE-SECRET` flags `PATH`, `PYTHONPATH`, `AUTH_MODE` | fixed (`a7a5b43`) |
| R-35 | high | False positive (CAUTION): `M2-MCP-SHELL` flags standard Windows `cmd /c npx ...` configs | fixed (`a7a5b43`) |
| R-36 | medium | False positive (CAUTION): `M2-INJECTION-PHRASE` flags `<system>` inside Markdown code blocks | fixed (`a7a5b43`) |
| R-37 | critical | Patcher `replaceValue()` corrupts unrelated servers, renames JSON keys after commas, skips `\u002f` | fixed (`a7a5b43`) |
| R-38 | medium | `--patch` makes unbounded sequential duplicate registry lookups and rejects 2-part PyPI versions | fixed (`a7a5b43`) |
| R-39 | medium | `render()` allows `\n` terminal output spoofing; CLI error handler prints unsanitized errors | fixed (`a7a5b43`) |
| R-40 | high | Unmasked secrets leaked in `evidence`/`--json` by `M2-MCP-REMOTE-HTTP`, `M2-CLAUDE-ALLOW-ALL`, `M2-MCP-SHELL` | fixed (`a7a5b43`) |
| R-41 | high | Live agent skills/commands under `test/`/`build/` subfolders (`.claude/skills/test/SKILL.md`) downgraded | fixed (`a7a5b43`) |
| R-42 | low | `lineOf()` reports wrong line when token appears earlier (e.g. `permissions.deny` before `allow`) | fixed (`a7a5b43`) |

## 4. Key Classes of Issues Found

- **Fetcher and archive hardening (R-2, R-3, R-4, R-5, R-6, R-7, R-10):** Closed URL path traversal on `codeload.github.com` (`#../../../other/repo`), gzip-bomb / entry-flood bypasses of `maxTotalBytes` by metering `gunzip` output directly, NUL-byte/UTF-16/oversized-file blind spots, missing timeouts, and unsafe tar path handling.
- **Comment, Unicode, and parser-level bypasses (R-15, R-25, R-32, R-33):** Replaced fragile line-based comment filtering (`/* */ ... /* */` and Python `//`) with a language-aware `codeLines()` view, decoded JSON `\uXXXX` escapes, stripped invisible characters (`U+200D`, `U+00AD`, Variation Selectors) before instruction matching, and removed `TODO:` prefix bypasses.
- **Indirection and context-downgrade evasions (R-9, R-16, R-18, R-19, R-20, R-41):** Closed `npm run <script>` indirection in install hooks, missing `exports`/`module`/extensionless hook entry points, extensionless shebang scripts, oversized hook targets, and severity downgrading of live agent files under `test/` or `build/` subfolders.
- **Patcher safety and output sanitization (R-37, R-38, R-39, R-40):** Replaced global regex `replaceValue()` with an exact-offset JSONC locator so diffs never mutate JSON keys or unrelated servers, deduplicated and capped registry lookups, centralized secret redaction across all finding evidence, and neutralized newlines/control characters in CLI output.
- **Real-world false positives (R-26, R-27, R-34, R-35, R-36):** Eliminated `DANGEROUS`/`CAUTION` false alarms on `RegExp.exec()`, commented `eval()`/`fetch()`, benign `echo` docs URLs in hooks, `PATH`/`PYTHONPATH`/`AUTH_MODE` env vars, Windows `cmd /c npx` wrappers, and `<system>` examples in Markdown code fences.

## 5. Known Limitations Still Open

Translated from the "Batasan yang diketahui" notes in `docs/CHANGELOG.md`:
- `M1-EXFIL` and `M1-OBFUSCATED-EVAL` rely on proximity or co-occurrence rather than data-flow analysis (`M1-EXFIL` uses a +/-40-line proximity window).
- Multi-line `subprocess` calls in `setup.py` remain a known detection gap.
- JS/TS regex literals are distinguished from division heuristically rather than by a full lexer.
- `M2-INJECTION-PHRASE` and `M2-SECRET-READ-INSTR` rely on phrase matching and line proximity (+/-3 lines), so paraphrased prompt injections can slip past (planned to be addressed by optional AI triage).
- The JSONC parser strips trailing commas with a regex.
