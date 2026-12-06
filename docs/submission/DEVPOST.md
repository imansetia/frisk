# Devpost draft — Frisk

Paste each section into the matching Devpost field. Track: **AI, Agentic Systems, Cybersecurity, and Dev Tools**.

**Project name:** Frisk

**Tagline (max 200 chars):** Frisk the repo before you install it. A zero-execution scanner that catches install-time malware, hidden prompt injections, risky MCP configs and leaky CI workflows, without running a line of the repo.

**Links:**
- Code: https://github.com/imansetia/frisk
- npm: https://www.npmjs.com/package/friskr
- Video: (YouTube/Vimeo link, embedding on)

---

## Inspiration

Installing a package, cloning a repo into an AI-enabled editor, or adding an MCP server all hand someone else's code
or instructions your permissions. Supply-chain attacks moved exactly there: `postinstall` droppers, credential
stealers, prompt injections hidden in `SKILL.md` and `CLAUDE.md` with characters people cannot see, MCP configs that
expose the whole disk, and CI workflows that give secrets to any pull request.

Most scanners either run the code in a sandbox or only check known CVEs. I wanted a check you can run in seconds,
before you trust a repo, that never executes anything from it.

## What it does

`npx friskr scan <github-url | folder>` reads a repo as text and gives a verdict: **SAFE**, **CAUTION** or
**DANGEROUS**, with a score and an explanation for every finding.

- **Install-time attacks:** install hooks that download or eval code, `setup.py` that runs commands, `curl | sh`,
  `eval(atob(...))`, code that reads `~/.ssh` or `.npmrc` and calls the network, VS Code tasks that run on folder open.
- **AI agents and MCP:** invisible Unicode Tag text (decoded so you can read it), bidi and zero-width tricks,
  prompt-injection phrases, instructions to read secrets and send them out, MCP servers rooted at `/` or `~`,
  unpinned or shell MCP servers, Claude Code settings that allow everything.
- **GitHub Actions and secrets:** `pull_request_target` jobs that check out PR code, script injection from PR titles,
  `write-all` tokens, unpinned actions, committed tokens and private keys (masked in every output).
- **Dependencies:** known vulnerabilities and known malware from OSV.dev, and typosquats of popular package names.

For what can be fixed mechanically it prints a patch (`--patch`, then `git apply`): invisible characters removed, MCP
roots narrowed, inline secrets moved to environment variables, packages and actions pinned. A repo that attacks on
install gets no patches, only "Do not install".

It runs four ways: the CLI, a local web UI (`npx friskr serve`, loopback only), a GitHub Action that fails the job and
writes a summary, and a library (`import { scan } from "friskr"`).

**Optional AI triage (`--ai`):** Gemini labels each finding "real" or "likely false positive" and writes a short
summary. Snippets are masked first and wrapped as untrusted data, repos that already attack on install are never sent,
and the AI can only add notes: it never changes the score or the verdict.

## How I built it

TypeScript on Node 22, one npm package (`friskr`), three runtime dependencies (`tar-stream`, `diff`, `yaml`).

- **Zero execution by design:** a GitHub repo is downloaded as one tarball and read in memory, never written to disk.
  A test scans Frisk's own source and fails if it ever contains `exec`, `eval`, dynamic `require` or a file write.
- **Rules read code, not comments:** each file is turned into a comment-blanked view, so a warning in a comment is not
  a finding. Files in tests, fixtures and build output count one severity level lower, except files that actually run
  on install.
- **Deterministic scoring:** 100 minus 40/20/8/2 per critical/high/medium/low finding; any critical means DANGEROUS.
- **Patches edit exact offsets** in the original file, so a fix never reformats a config.
- **Every output is hardened:** terminal text is stripped of control and bidi characters, the web UI renders repo text
  as plain text under a strict CSP, and Markdown output was checked against GitHub's renderer so repo text cannot
  create links, mentions, issue references or math.

**My role.** I designed Frisk and led it from start to release. AI tools wrote and audited the code; every decision
about what Frisk checks, how it scores and how it ships was mine, and each one is dated in the repo
([SPEC.md §17](https://github.com/imansetia/frisk/blob/main/SPEC.md) and
[CHANGELOG](https://github.com/imansetia/frisk/blob/main/docs/CHANGELOG.md), "Keputusan pemilik proyek" = project
owner's decision). Concretely, I:
- chose the problem and the scope: four threat areas (install-time attacks, AI agents and MCP, GitHub Actions and
  secrets, dependencies) and the zero-execution rule that nothing from the target ever runs;
- set the scoring policy: how severe each kind of finding is (for example, a vulnerable dependency is capped at high,
  unpinned actions and missing permissions are low hygiene findings, dependency and hygiene penalties count once per
  repo);
- designed the two-AI workflow: one tool builds, a different one audits each slice without touching code, and I run
  every audit round and decide which findings to fix and which to answer with a reason;
- made the judgment calls on real results, for example keeping lodash as DANGEROUS because its lockfile pins a
  known-malware package, and treating AI triage as notes that can never change a verdict;
- chose the product shape: a self-hosted tool (CLI, local web UI, GitHub Action, library) instead of a hosted service,
  so scanned code never passes through anyone else's server;
- tested and shipped it myself: ran the tests against the real Gemini API (they showed one model alias never answered,
  so the default changed), set up npm with two-factor authentication and published `friskr@0.1.0`, then `0.1.1` with the fixes from the Kiro audits.

**AI tools used (as required by the rules):**
- **Claude Code (Claude Opus)** wrote the code, tests and fixtures, slice by slice, following the scope and decisions
  above.
- **Antigravity (Gemini)** audited every slice independently, without editing code: 9 audit rounds, 82 findings, each
  fixed or answered with a reason in `docs/REVIEW.md`.
- **Kiro** investigated Frisk on its own and found two real bypasses (a UTF-8 BOM that hid `package.json` and agent
  configs, and a symlinked `CLAUDE.md`), both fixed; it took over the audits from
  audit #7 when Antigravity hit its usage limit.
- **Gemini API** (`gemini-flash-lite-latest`) powers the optional `--ai` triage at runtime.

**Other APIs and libraries:** OSV.dev (vulnerabilities and malware), GitHub (repo download, commit SHAs), npm and PyPI
registries (version pins), `tar-stream`, `diff`, `yaml`, TypeScript, Vitest.

## Challenges I ran into

- **False positives on real code.** Early versions called popular repos dangerous. I built a benchmark of 25 popular
  repos (`npm run eval`) and tuned rules until none was DANGEROUS without a real reason. The one remaining DANGEROUS
  (lodash) is a true positive: its old lockfile pins `fsevents@1.2.2`, which OSV lists as malware.
- **Escaping for GitHub Markdown.** Escapes that look correct (`&#64;`, `\|`, `\$`) still produce mentions, broken
  tables and math on GitHub. I tested every candidate against GitHub's own Markdown API before trusting it.
- **Prompt injection against the AI layer.** The scanned repo is hostile by assumption, so the model gets repo text
  only inside a random per-request delimiter, with hidden characters made visible and secrets masked, and its answer
  is validated field by field.

## Accomplishments that I'm proud of

- Published on npm: `npx friskr` works today, and the GitHub Action runs green on this repo's own CI.
- 356 tests, including the guard that Frisk never executes or writes anything.
- 95 findings from two independent AI auditors (Antigravity, then Kiro), each fixed or answered with a reason.
- On the 25-repo benchmark: 0 unexplained DANGEROUS verdicts, 0.20 high-or-worse findings per repo, median scan 5.6 s including the download and OSV lookups (run 6 Dec).
- In testing, Gemini labeled all six attacks in the poisoned-skill fixture as real, and did not follow the
  "ignore all previous instructions" text hidden inside them.

## What I learned

Treating every byte of the target as hostile changes everything: not just the rules, but how you print a file name,
render a table, or ask an AI for a second opinion. And independent audits catch what the builder cannot see:
several of the most important fixes came from the auditor, not from me.

## What's next for Frisk

- Read `yarn.lock` and `pnpm-lock.yaml`.
- Data-flow checks instead of line proximity for exfiltration.
- A larger typosquat list, and a pinned dependency tree (`npm-shrinkwrap.json`) for the CLI itself.
- A pre-install hook so `npm install` can ask Frisk first.

## Built with

typescript, node.js, npm, github-actions, osv, gemini, claude-code, antigravity, vitest, tar-stream
