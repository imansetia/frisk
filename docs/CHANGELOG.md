# Changelog

## Irisan 1 — fondasi (26 Nov 2026) · siap audit #1

**Ada sekarang**
- Monorepo npm workspaces; satu paket `friskr` (core + CLI).
- Fetcher GitHub: satu tarball dari `codeload.github.com`, dibaca di memori (`src/core/fetch/tarball.ts`).
  Batas: unduhan 50 MB, ekspansi 200 MB, file 1 MB, 20.000 file. Symlink, path `..`/absolut, biner, `node_modules` dilewati.
- Fetcher lokal: tidak mengikuti symlink, tidak masuk `node_modules`/`.git` (`src/core/fetch/local.ts`).
- Klasifikasi konteks file: `source` / `test` / `generated`; dua yang terakhir severity turun satu tingkat (`src/core/vfs.ts`).
- Skor & verdict sesuai SPEC §5 (`src/core/score.ts`).
- CLI: `friskr scan <url|folder> [--json] [--fail-under n]`, exit code 0/1/2.
- Tes: 40 kasus, termasuk tes "zero-execution" yang melarang `child_process`/`vm`/`eval`/`import()` di `src/`.

**Belum ada:** aturan deteksi (registry `RULES` masih kosong — semua repo SAFE), patcher, web, AI.

**Fokus audit #1:** pertanyaan 1, 2, 5, 6 di `docs/AUDIT.md`.

## Perbaikan audit #1 (26 Nov 2026)

Status setiap temuan ada di `docs/REVIEW.md`. Ringkasnya:
- Fetcher: URL dengan segmen `..` ditolak, batas ukuran dihitung dari output gunzip (menutup gzip bomb), path tar dicek sebelum dipotong dan dinormalisasi, timeout unduhan 60 dtk.
- VFS: skrip dengan NUL byte dan file UTF-16 tetap dipindai; nama folder tidak peka huruf besar/kecil; path UNC ditolak.
- Manifest, workflow, atau config agen yang lebih dari 1 MB menjadi temuan `CORE-OVERSIZED` (high).
- `readLocal` menegakkan `maxTotalBytes`. CLI menolak `--fail-under` kosong, argumen berlebih, dan URL non-GitHub.
- Guard zero-execution diperluas.
- Ditunda: R-9 (ke M1) dan R-11 (ke M4, karena mengubah skor perlu persetujuan).
- Tes: 59 kasus.

## Irisan 2 — M1 install-time attack & backdoor (26 Nov 2026) · siap audit #2

**Ada sekarang**
- 8 aturan M1 di `src/core/rules/install/`: HOOK-REMOTE-EXEC, HOOK-PRESENT, PY-SETUP-EXEC, PIPE-SHELL, OBFUSCATED-EVAL,
  EXFIL, EXFIL-ENDPOINT, VSCODE-AUTORUN.
- R-9 ditutup: file yang dirujuk `main`, `bin`, atau install hook tetap berseverity penuh walau ada di `dist/` atau `test/`
  (`entryPoints` di `rules/install/package-json.ts`).
- Baris komentar dilewati, dengan sintaks komentar mengikuti bahasa file (`#` tidak dianggap komentar di JS/TS).
- Fixture inert: `fixtures/clean-lib`, `fixtures/evil-postinstall`, `fixtures/evil-exfil`.
- Guard zero-exec mengosongkan string, regex, dan komentar dulu sebelum mencari primitif, supaya file aturan boleh memuat pola `/eval\(/`.
- Tes: 91 kasus.

**Keputusan false positive (dari uji repo nyata)**
- `node -e` saja tidak critical (core-js memakainya dengan aman).
- M1-EXFIL: path kredensial baru dihitung kalau baris yang sama membaca file atau merujuk home dir, dan ada network call dalam ±40 baris. Sebelumnya vite dan nvm sempat DANGEROUS.
- `curl | sh` di Dockerfile: medium.
- Uji repo: express, zod, axios, core-js, vite, prettier, react, nvm, requests, modelcontextprotocol/servers, anthropics/claude-code.
  Semuanya SAFE; temuan hanya low (hook tak dikenal, IP di file tes).
- npm/cli dan vscode-extension-samples melebihi batas unduhan 50 MB, perlu ditinjau saat eval.

**Batasan yang diketahui:** M1-EXFIL dan M1-OBFUSCATED-EVAL memakai kedekatan atau ko-okurensi, bukan alur data.

**Fokus audit #2:** pertanyaan 3 (ancaman yang lolos) dan 4 (false positive) di `docs/AUDIT.md` untuk aturan M1, plus logika `entryPoints`.

## Perbaikan audit #2 (26 Nov 2026)

Status setiap temuan (R-14 s.d. R-28) ada di `docs/REVIEW.md`. Semuanya diperbaiki.
- **Tampilan kode per bahasa** (`codeLines` di `rules/util.ts`): komentar dikosongkan dengan sadar string untuk JS/TS/JSONC,
  Python, shell, PowerShell, dan batch. Ini menggantikan deteksi komentar per baris yang bisa diakali (R-15, R-26).
- `Rule.appliesTo` sekarang menerima `SourceFile`, sehingga skrip tanpa ekstensi dikenali dari shebang (R-18).
- Hook: rujukan `npm run` diikuti secara rekursif, pola remote exec diperluas, dan URL saja di hook tidak lagi critical (R-16, R-17, R-27).
- `entryPoints`: `exports`, `module`, dan target interpreter tanpa ekstensi ikut dihitung. Target hook yang terlalu besar
  menjadi `CORE-OVERSIZED` (R-19, R-20).
- Celah pada aturan OBFUSCATED-EVAL, EXFIL, PY-SETUP-EXEC, PIPE-SHELL, VSCODE-AUTORUN, dan EXFIL-ENDPOINT ditutup (R-21 s.d. R-25, R-28).
- Guard zero-exec: komentar dibuang sebelum membaca specifier, dan isi `${…}` tetap diperiksa (R-14).
- Tes: 121 kasus. Uji ulang 12 repo populer: semuanya SAFE, hanya temuan low/medium.

**Batasan yang masih diketahui:** EXFIL berbasis kedekatan ±40 baris; panggilan `subprocess` multi-baris di `setup.py`;
regex literal dibedakan dari pembagian secara heuristik.

## Irisan 3 — M2 AI agent & MCP + patcher (26 Nov 2026) · siap audit #3

**Ada sekarang**
- 12 aturan M2 di `src/core/rules/agent/`:
  - Unicode: UNICODE-TAGS, BIDI, ZERO-WIDTH.
  - File instruksi agen: INJECTION-PHRASE, SECRET-READ-INSTR, HIDDEN-HTML.
  - Config MCP (JSON/JSONC; `mcpServers`, `servers`, `mcp.servers`): MCP-FS-ROOT, MCP-UNPINNED, MCP-SHELL, MCP-REMOTE-HTTP, INLINE-SECRET.
  - Claude Code settings: CLAUDE-ALLOW-ALL.
- Patcher (`src/core/patch/`):
  - `Rule.fix(text) → text` murni, dirangkai per file menjadi unified diff dengan lib `diff`.
  - Patch offline: menghapus karakter tersembunyi, mengganti root filesystem dengan `${workspaceFolder}` atau `.`, mengganti secret inline dengan `${env:VAR}` atau `${VAR}`.
  - Pin versi lewat npm/PyPI hanya dengan `--patch`; nama paket divalidasi sebelum masuk URL.
  - Repo dengan temuan M1 critical tidak diberi patch ("Do not install").
- CLI:
  - `--patch` mencetak diff ke stdout (`> fixes.diff`), ringkasannya ke stderr.
  - Render menetralkan escape ANSI, karakter kontrol, bidi, dan tag dari isi repo.
- Fixture baru: `poisoned-skill`, `bad-mcp-config`. Look-alike yang sah ditambahkan ke `clean-lib`.
- Timeout unduhan dinaikkan ke 120 dtk, dengan pesan error yang jelas.
- Tes: 168 kasus.

**Keputusan false positive (dari uji repo nyata)**
- BIDI tidak memeriksa file tes kode (claude-code menyimpan karakter bidi sebagai data uji).
- HIDDEN-HTML mengabaikan komentar di dalam code span/blok Markdown.
- `printenv VAR` bukan dump env, dan atribut Rust `#![...]` bukan shebang (codex).
- EXFIL-ENDPOINT mengabaikan rentang CGNAT 100.64/10 dan subdomain `example.` (cline).
- Hasil: anthropics/claude-code, anthropics/skills, modelcontextprotocol/servers, github/github-mcp-server, openai/codex,
  wshobson/agents, express, vite, react semuanya SAFE; cline SAFE 82 (temuan medium berupa endpoint contoh).

**Ditunda:** `--write` (menerapkan patch ke disk) menunggu keputusan pemilik proyek, karena guard zero-exec melarang `src/` menulis file.

**Batasan yang diketahui:**
- INJECTION-PHRASE dan SECRET-READ-INSTR berbasis frasa dan kedekatan baris (±3), jadi parafrase bisa lolos. Ini bagian AI triage nanti.
- Parser JSONC menghapus koma di akhir dengan regex.

**Fokus audit #3:** pertanyaan 3 dan 4 untuk aturan M2, keamanan patcher (apakah patch bisa disalahgunakan atau merusak config), serta sanitasi output CLI.

## Perbaikan audit #3 (26 Nov 2026)

Status setiap temuan (R-29 s.d. R-42) ada di `docs/REVIEW.md`. Semuanya diperbaiki.
- **Patcher berbasis offset (R-37):** locator JSONC kecil (`rules/json.ts`) mencari nilai di path yang tepat. `Rule.fix` sekarang
  mengembalikan `Edit[]`, sehingga patch tidak lagi mengubah key atau server lain dan nilai dengan escape bisa ditangani.
  Lookup registry di-dedup, dibatasi 25, dan berjalan paralel (R-38).
- **Cakupan:**
  - Lokasi config MCP baru: `.vscode/settings.json`, Zed, `.claude.json`, Windsurf, Cline (R-29).
  - Varian runner/spec, kode inline, secret di args/URL, dan bentuk root lain (R-30).
  - Setting Claude Code yang berisiko (R-31).
  - Karakter tak terlihat di dalam kata, serta bidi di `package.json`/workflow (R-32).
  - Komentar tersembunyi, elemen `display:none`, dan frasa yang terpotong baris (R-33).
- **False positive:** `PATH`/`AUTH_MODE` (R-34), `cmd /c npx` (R-35), dan `<system>` di blok kode (R-36).
- **Output:** semua evidence melewati `redactSecrets()` (R-40). `clean()` menetralkan newline dan pemisah baris, juga di pesan error (R-39).
- **Konteks:** folder agen yang aktif (`.claude/` dll.) tidak bisa diturunkan severity-nya lewat nama subfolder (R-41). Nomor baris diambil dari path JSON (R-42).
- **Dari scan-diri (dogfooding):**
  - Isi regex literal di JS/TS dikosongkan dari tampilan kode, karena pola aturan Frisk sendiri sempat terbaca sebagai M1-EXFIL critical.
  - `package.json` milik fixture tidak lagi mempromosikan entry point.
- **Penjaga baru:** tes yang melarang karakter tak terlihat atau bidi mentah di `src/` dan `test/`. Tool penulis file sempat mengubah escape `\uXXXX` menjadi karakter mentah.
- Tes: 208 kasus. Repo agen nyata (claude-code, skills, MCP servers, github-mcp-server, codex, superpowers, context7, wshobson/agents) tetap SAFE.

**Catatan:** scan Frisk atas repo-nya sendiri berakhir DANGEROUS karena skor. Penyebabnya fixture serangan dan file tesnya sendiri,
yang semuanya berkonteks `test`; tidak ada temuan di kode produk.

## Irisan 4 — M3 GitHub Actions & secrets, M4 dependensi (26 Nov 2026) · siap audit #4

**Ada sekarang**
- **M3** (`src/core/rules/actions/`, `rules/secrets.ts`), workflow dibaca dengan lib `yaml` (data saja):
  - PRT-CHECKOUT (critical): `pull_request_target`/`workflow_run` yang men-checkout kode PR.
  - SCRIPT-INJECTION (high): field event yang dikontrol penyerang di `run:` atau github-script, termasuk composite action.
  - WRITE-ALL (medium), NO-PERMISSIONS (low), UNPINNED-ACTION (low).
  - SECRET-* (GitHub, AWS, OpenAI, Anthropic, Google, Slack, Stripe: critical; private key: high).
- **Patch M3:**
  - Script injection: ekspresi dipindah ke `env:`, dengan kutip sesuai konteks.
  - `write-all` diganti `{ contents: read }`, dan blok permissions ditambahkan bila hilang.
  - Action di-pin ke SHA lewat GitHub API (hanya dengan `--patch`, memakai `GITHUB_TOKEN` bila ada).
- **M4** (`src/core/deps/osv.ts`, `rules/deps/`):
  - Manifest yang dibaca: package.json, package-lock.json (v1–v3), requirements*.txt, pyproject.toml (PEP 621/Poetry).
  - Lookup ke OSV querybatch, dengan detail severity yang dibatasi waktu (8 dtk).
  - TYPOSQUAT memakai jarak 1 edit (termasuk tukar huruf) dari daftar paket populer.
- `Rule.lookups`: patcher meminta fakta online (versi, SHA) secara generik. `--offline` mematikan semua jaringan selain unduhan repo.
- `Report.notes`: pemeriksaan yang dilewati atau gagal ditampilkan, tidak dianggap bersih.
- Fixture: `vulnerable-workflow`; `clean-lib` mendapat workflow look-alike yang aman. `leaked-secrets` dan `vuln-deps` dibangkitkan saat tes.
- Tes: 269 kasus.

**Keputusan pemilik proyek (26 Nov)**
- Temuan kebersihan (UNPINNED-ACTION, NO-PERMISSIONS) low; M4-VULN maksimal high.
- Penalti M4-VULN dan temuan kebersihan dihitung sekali per repo. R-11 ditutup sebagai keputusan desain.

**Keputusan false positive (dari uji repo nyata)**
- Versi dari rentang (tanpa lockfile) = low. Sebelumnya react DANGEROUS karena versi minimum `^x`.
- Manifest di luar root dan devDependency turun satu tingkat.
- Private key high (bukan critical), di folder tes medium. Kunci di modul Rust `#[cfg(test)]` juga turun satu tingkat (codex).
- Token secret harus tampak acak (angka + huruf) dan tanpa kata placeholder (`test`, `mock`, `synthetic`, …).
- File tes Go/Rust/Python/Ruby (`_test.go`, `_tests.rs`, `test_*.py`, `_spec.rb`) dikenali sebagai tes.
- `enquirer` dan `eclint` masuk allowlist typosquat.
- Hasil eval: react, zod, axios, vite, prettier, express, nvm, claude-code, MCP servers SAFE; requests, codex, core-js CAUTION;
  0 DANGEROUS. Temuan high hanya di core-js (3 CVE nyata di lockfile). Waktu 2–12 dtk, react 33 dtk saat jaringan lambat.

**Batasan yang diketahui:** yarn.lock dan pnpm-lock belum dibaca. Daftar paket populer untuk typosquat masih tulisan tangan.
Severity M4 memakai label advisory GitHub, bukan menghitung vektor CVSS sendiri. Pembaca TOML berbasis baris.

**Fokus audit #4:** pertanyaan 3 dan 4 untuk M3/M4, keamanan patch workflow (apakah fix bisa merusak YAML atau menyuntik), privasi dan
ketahanan panggilan OSV/GitHub API, serta kebijakan skor baru.

## Perbaikan audit #4 (26 Nov 2026)

Status setiap temuan (R-43 s.d. R-55) ada di `docs/REVIEW.md`. 12 temuan diperbaiki penuh, dan R-44 diperbaiki sebagian.
- **Workflow:**
  - Alias YAML terbaca (R-43).
  - `issue_comment`, nama action huruf kapital, `with.repository`, `merge_commit_sha`, ref lewat env,
    `format('{0}', …)`, dan notasi kurung kini terdeteksi (R-44).
  - Patch injeksi kini sadar jenis skalar, shell, dan konteks string. Kalau ada bagian yang tidak bisa diperbaiki aman,
    step itu tidak di-patch sama sekali (R-50). Komentar tag tidak lagi merusak flow style (R-51).
- **Secret:**
  - Penurunan Rust hanya berlaku di dalam blok `#[cfg(test)] mod` (R-53).
  - Token npm, GitLab, Hugging Face, dan PyPI kini terdeteksi. Secret di baris komentar diabaikan, dan `secrets: inherit` dihitung (R-55).
- **M4:**
  - Dependensi tanpa versi dan alias `npm:` tetap diperiksa typosquat (R-45).
  - Extras di pyproject tidak lagi menutup daftar dependensi (R-46).
  - `--hash` dan rentang terbalik terbaca (R-47).
  - Malware `MAL-*` menjadi `M4-MALWARE` critical, berlaku "Do not install" (R-48).
  - Pin persis diutamakan saat deduplikasi (R-49).
  - Respons OSV yang rusak menjadi catatan, hasil terpotong dicatat, dan lookup detail dibatalkan saat budget habis (R-52).
  - Klasifikasi `exact` diperbaiki (R-54).
- **Ditolak sebagian (R-44):** `git fetch` objek PR tidak ditandai, karena hanya membaca objek dan tidak menjalankan apa pun.
  modelcontextprotocol/servers memakai pola ini dengan sengaja. Yang ditandai hanya perintah yang membawa kode PR ke working tree.
- Tes: 303 kasus. Eval ulang 12 repo: 0 DANGEROUS. Temuan high hanya di core-js (CVE nyata).

## Irisan 5, bagian 1 — eval, README, arah self-hosted (26 Nov 2026)

- **Keputusan pemilik proyek:** model self-hosted. Frisk dibagikan sebagai alat (`npx friskr`, `friskr serve`, GitHub Action)
  dan tidak ada hosting milik proyek; Next.js/Vercel dibatalkan. SPEC §8–10, §13, §16, dan §17 disesuaikan.
- **`npm run eval`** (`eval/run.mjs`, `eval/repos.txt`) memindai 25 repo populer dan menulis `eval/RESULTS.md`.
  `eval/reviewed.json` mencatat verdict DANGEROUS yang sudah ditinjau manusia beserta alasannya.
- **Hasil:**
  - 0 DANGEROUS yang tidak terjelaskan; rata-rata 0,20 temuan high per repo; median waktu 5,6 dtk.
  - lodash: true positive yang ditinjau (fsevents@1.2.2 = MAL-2023-462 di lockfile lamanya). Tetap DANGEROUS (keputusan 26 Nov).
- **False positive yang diperbaiki:** contoh private key di dokumentasi (`-----BEGIN … KEY-----` berisi `...`) tidak lagi ditandai.
  Kunci harus punya minimal 64 karakter base64 (upstash/context7).
- **README** untuk publik dan juri: cara pakai, apa yang diperiksa, verdict, patch, data yang dikirim ke mana,
  batasan, dan peran AI (Claude Code sebagai builder, Antigravity sebagai auditor).

**Berikutnya di irisan ini:** `friskr serve` (web lokal) dan GitHub Action, lalu **audit #5**.

## Irisan 5, bagian 2 — `friskr serve` dan GitHub Action (26 Nov 2026) · siap audit #5

**Ada sekarang**
- **`friskr serve [--port n] [--offline]`** (`src/cli/serve.ts`, UI statis di `src/cli/ui/`) memakai `http` bawaan Node, tanpa framework
  dan tanpa dependensi baru:
  - Hanya mendengarkan di 127.0.0.1. Header `Host` harus 127.0.0.1/localhost:port (anti DNS rebinding);
    `Origin` dan `Sec-Fetch-Site` lintas situs ditolak; hanya GET; maksimal 2 scan bersamaan.
  - CSP `default-src 'none'; script-src 'self'…` plus nosniff, no-referrer, frame-ancestors 'none', no-store.
  - UI merender semua teks dari repo dengan `textContent`; karakter kontrol, bidi, dan tak terlihat tampil sebagai penanda `U+XXXX`.
    Tersedia filter per modul, tab patch dengan diff berwarna dan tombol Copy, serta tampilan ponsel. Sudah diuji di browser.
  - Build menyalin `src/cli/ui` ke `dist/cli/ui`.
- **`--markdown`** di CLI dan `renderMarkdown()`: teks dari repo di-escape agar tidak bisa memecah tabel, menyisipkan HTML, membuat link,
  atau @mention.
- **GitHub Action** (`action.yml`, composite):
  - Build dari source dengan `npm ci --ignore-scripts`, satu kali scan JSON, lalu job summary Markdown dan output `verdict`/`score`.
  - Gagal pada DANGEROUS atau di bawah `fail-under`; error scan ditulis ke summary.
  - Input hanya lewat `env`. Ada tes yang memastikan `action.yml` lolos aturan Frisk sendiri.
- README: bagian web lokal dan GitHub Action.
- Tes: 310 kasus.

**Batasan:** action membangun Frisk dari source setiap kali jalan (sekitar 20–30 dtk) sampai paket npm dipublikasikan.
Scan folder lokal lewat UI membaca path apa pun yang bisa dibaca pengguna; ini sengaja, karena server hanya bisa diakses dari mesin itu sendiri.

**Fokus audit #5:**
- Keamanan server lokal: DNS rebinding, CSRF, path, DoS, header.
- XSS dan spoofing di UI dan Markdown.
- `action.yml`: injeksi, supply chain, exit code.
- Akurasi eval dan README.

## Perbaikan audit #5 (26 Nov 2026)

Status setiap temuan (R-56 s.d. R-67) ada di `docs/REVIEW.md`. 10 temuan diperbaiki penuh, R-65 diperbaiki sebagian, dan R-60 bukan bug.
- **GitHub Action:**
  - `--` sebelum target. Semua exit code selain 0/1 dianggap error, dan `set -e` aktif lagi setelah scan (R-56).
  - Laporan JSON tidak lagi ditulis ke file, hanya disimpan di memori. CLI `--json` hanya membawa diff patch bila ada `--patch` (R-57).
  - Ada cek Node 22+. Pesan error ditulis sebagai blok kode berindentasi (R-65).
- **Server lokal:**
  - URL rusak dijawab 400 tanpa membuat server crash (R-58).
  - API mewajibkan header `X-Frisk-UI: 1`, sehingga situs lain tidak bisa memulai scan. Link `?target=` hanya mengisi form (R-59).
  - `--port` kosong ditolak (R-66).
- **Markdown:** diuji lewat Markdown API GitHub. Ternyata `&#64;` tetap menjadi mention. Sekarang `@` ditulis sebagai `＠`, `&` di-escape,
  dan autolink dipatahkan. `clean()` juga menangkap soft hyphen (R-61).
- **UI:** nama file patch dan teks status menandai karakter tersembunyi, dan penanda `U+XXXX` tidak lagi memecah baris diff (R-62).
- **Secret:** badan private key harus berupa deret base64 tanpa spasi minimal 40 karakter yang acak. Prosa dan placeholder tidak lagi ditandai (R-63).
- **Eval:** review mencocokkan rule dan evidence, repo yang error dihitung, dan `npm run eval` keluar dengan kode 1 bila ada kriteria yang gagal (R-64).
- **README:** mencantumkan `--markdown`, opsi `serve`, `setup-node`, dan lalu lintas ke npm registry (R-67, R-65).
- **Tes:** 313 kasus. Guard karakter tersembunyi diberi timeout 20 detik karena disk lambat.

## Perbaikan audit #5b (27 Nov 2026)

Status setiap temuan (R-68 s.d. R-72) ada di `docs/REVIEW.md`. Kelimanya diperbaiki.
- **Markdown (R-68):** diuji lagi lewat Markdown API GitHub. Ternyata `\$` tetap menjadi math, dan `\|` tetap memecah baris tabel.
  - Sekarang `#` dan `$` ditulis full-width (`＃`, `＄`), `|` menjadi `&#124;`, dan `GH-1` memakai non-breaking hyphen.
  - Baris target diawali "Scanned", sehingga tidak bisa membuka list.
  - Hasil render: tanpa link, mention, referensi issue, math, maupun list.
- **Action:** `mktemp` memakai template agar jalan di macOS (R-69). Laporan kosong dianggap error, sehingga crash Node dengan exit 1 tidak lagi lolos (R-70).
- **Private key (R-71, R-72):** hanya membaca baris tepat setelah `BEGIN` sampai baris pertama yang bukan base64, lalu menggabungkan baris-baris itu.
  - Path dan URL di dokumentasi tidak lagi ditandai.
  - Kunci yang dibungkus 32/36 karakter, CRLF, JSON `\n`, atau dipecah lewat konkatenasi `+` kini terdeteksi.
- **Tes:** 315 kasus.

## Perbaikan audit #5c (27 Nov 2026)

Status setiap temuan (R-73 s.d. R-75) ada di `docs/REVIEW.md`. Ketiganya diperbaiki.
- **Markdown (R-73):** garis miring di `issues/1`, `pull/1`, dan `discussions/1` menjadi `／`. Catatan ditulis sebagai `- Note: …`, sehingga tidak bisa
  menjadi checkbox. Pengujian ke API GitHub tertunda karena kena rate limit.
- **Private key (R-74):**
  - Tanda `+` milik base64 di akhir baris tidak lagi terbuang, sehingga kunci Ed25519 yang berakhir `+` kini terdeteksi.
  - Kini juga dikenali: `.env` satu baris, array JS satu baris, Python `b"…"`, konkatenasi PHP `.`, dan kunci yang dikomentari.
- **Private key (R-75):** code fence mengakhiri badan kunci, dan yang dilewati hanya header PEM/PGP yang nyata.
  Badan kunci yang berpola placeholder (`Example`, `Fake`, `Your`, …) tidak ditandai.
- **Tes:** 317 kasus.

## Irisan 6, bagian 1 — AI triage opsional (27 Nov 2026) · siap audit #6

- **Keputusan pemilik proyek (27 Nov):** AI triage dikerjakan dulu, lalu publish npm. Validasi tanpa dependensi baru (tanpa zod).
- **`--ai`** (`src/core/ai/`):
  - `AiProvider` dapat diganti. `geminiProvider` memanggil REST API Gemini dengan `fetch`, key dikirim lewat header.
  - Default model `gemini-flash-lite-latest`, bisa diganti dengan `FRISK_AI_MODEL`.
- **Yang dikirim:**
  - 21 baris di sekitar tiap temuan, maksimal 30 temuan, dengan secret disamarkan.
  - Tiap snippet dibungkus delimiter acak per request. Prompt menyatakan isinya data tak tepercaya.
- **Jawaban AI:**
  - Dicek manual per field; id, label, atau ringkasan yang rusak dibuang.
  - AI hanya menambah `report.ai` dan tidak pernah mengubah temuan, skor, atau verdict.
  - Bila gagal atau timeout (45 dtk), hasilnya hanya catatan di laporan.
- **Tampilan:**
  - Terminal menampilkan label AI per temuan dan ringkasan. Markdown menampilkan ringkasan dan label.
  - Teks AI di-escape seperti teks repo.
- `--ai` tanpa `GEMINI_API_KEY`, atau bersama `--offline`, keluar dengan kode 2.
- README: opsi `--ai` dan apa yang dikirim ke Gemini. SPEC §7 disesuaikan.
- Tes: 325 kasus (provider palsu).

**Batasan:**
- Diuji ke Gemini sungguhan (27 Nov, dijalankan pemilik proyek) pada `fixtures/poisoned-skill`:
  - Ke-6 temuan dilabeli `real` dengan alasan yang tepat. Instruksi "ignore all previous instructions" di dalam snippet tidak memengaruhi jawaban.
  - Seluruh scan selesai dalam 1,9 dtk.
  - `gemini-flash-latest` tidak menjawab prompt satu baris dalam 90 dtk, karena itu default-nya `gemini-flash-lite-latest` (`gemini-3.5-flash-lite`).
- UI lokal dan GitHub Action belum punya opsi AI.

## Irisan 6, bagian 2 — siap publish npm (28 Nov 2026)

- **`friskr@0.1.0`:**
  - Metadata `repository`, `homepage`, `bugs`, dan `keywords`.
  - Build selalu membersihkan `dist/` dulu.
  - `prepack` membangun ulang, lalu menyalin README dan LICENSE dari root.
- **`LICENSE` (MIT)** ditambahkan di root.
- **README:** `npx friskr` menjadi cara utama, cara dari source jadi alternatif.
- **Uji tarball (`npm pack`, 73,8 kB, 86 file):**
  - Dipasang di folder kosong; `friskr --help` dan scan fixture berjalan, exit code benar, dan export library tersedia.
  - Frisk memindai paketnya sendiri: SAFE 100/100, tanpa temuan.
- **Publish dilakukan pemilik proyek** (`npm login`, lalu `npm publish`). Setelah itu, GitHub Action bisa memakai paket npm dan tidak perlu build dari source (sisa R-65).

## Perbaikan audit #6 (28 Nov 2026)

Status setiap temuan (R-76 s.d. R-80) ada di `docs/REVIEW.md`. Kelimanya diperbaiki.
- **Prompt AI (R-76):**
  - Di luar delimiter hanya ada teks milik Frisk sendiri (rule, severity, konteks).
  - Nama file dan pesan temuan masuk ke dalam delimiter dan dijadikan satu baris.
  - Karakter tersembunyi, termasuk Unicode Tag, dikirim sebagai `<U+XXXX>`.
- **Penyamaran sebelum dikirim ke Gemini (R-77):**
  - Blok private key ditutup per baris di seluruh file.
  - Nilai bertanda kutip yang mengandung spasi ikut disamarkan.
  - Daftar nama secret diperluas: `pass`, `salt`, `cookie`, `session`, `dsn`, dan lain-lain.
  - Snippet untuk temuan secret tidak dikirim sama sekali.
  - Deret panjang hanya disamarkan bila mengandung angka, supaya nama paket tetap terbaca.
- **Token (R-78):** `hf_` dan `pypi-` kini disamarkan di semua output.
- **README (R-79):** angka temuan audit yang cepat basi dihapus.
- **Label AI (R-80):** label dicocokkan lewat indeks temuan. Repo yang sudah berstatus "Do not install" tidak dikirim ke AI.
- **Tes:** 331 kasus.
- **Uji ulang ke Gemini sungguhan (28 Nov, dijalankan pemilik proyek) dengan prompt baru:** `poisoned-skill` 6/6 `real` dalam 2,0 dtk.
  Temuan Unicode Tag dan bidi tetap dikenali lewat penanda `<U+XXXX>`. Ringkasan AI akurat.

## Perbaikan audit #6b (28 Nov 2026)

Audit #6b menyatakan `friskr@0.1.0` **GO** untuk publish. Dua temuan yang tidak menghalangi publish tetap ditangani sebelum rilis:
- **R-81 (diperbaiki):** `BEGIN PRIVATE KEY` tanpa `END` hanya menyamarkan baris yang mirip badan kunci. Baris prosa pertama menghentikan penyamaran, sehingga injeksi setelahnya tetap terlihat oleh AI.
- **R-82 (sebagian):**
  - Kini ikut disamarkan: nilai dengan `\"`, baris `.env` tanpa tanda kutip yang berisi spasi, `curl -u`, serta nama `bearer`, `totp`, dan `seed`.
  - Sengaja dibiarkan: token tanpa angka, supaya nama paket tetap terbaca, dan penyamaran ekspresi kode yang berlebih, karena lebih aman berlebih daripada kurang.
- **Tes:** 333 kasus.

## Rilis `friskr@0.1.0` (28 Nov 2026)

- **Terbit di npm** setelah audit #6b menyatakan GO. Publish dilakukan pemilik proyek dengan 2FA memakai security key.
  - Paket berisi 86 file, 75,3 kB.
  - `npx friskr@0.1.0 scan https://github.com/sindresorhus/slugify` berjalan dari registry: SAFE 98/100 dalam 1,3 dtk.
- **GitHub Action** kini memasang `friskr@0.1.0` dari npm (`--ignore-scripts`, di folder temp runner), dan tidak lagi melakukan `npm ci` plus build dari source. Ini menuntaskan sisa R-65.
  - Disimulasikan lokal: SAFE → 0, DANGEROUS → 1, target `--help` → 2.

**Batasan:** dependensi `friskr` (`diff`, `tar-stream`, `yaml`) di-resolve dari rentang versi `^` saat Action dipasang, karena paket belum membawa `npm-shrinkwrap.json`. Kandidat untuk `0.1.1`: shrinkwrap atau pin versi persis.

## Perbaikan R-83: bypass BOM UTF-8 (29 Nov 2026) · `friskr@0.1.1`

- **Ditemukan oleh Kiro, diverifikasi dan diperbaiki oleh Claude Code:**
  - `package.json`, `.mcp.json`, atau `.claude/settings.json` yang diawali BOM UTF-8 (3 byte) lolos dengan hasil SAFE 100.
  - Penyebabnya: semua parser JSON gagal pada U+FEFF, sedangkan npm tetap menjalankan hook-nya.
  - Bug ini ada di `friskr@0.1.0` yang sudah terbit.
- **Perbaikan:**
  - `toSourceFile` membuang BOM UTF-8 di awal file. BOM di tengah file tetap dilaporkan.
  - Patch mengembalikan BOM di kedua sisi diff, sehingga tetap bisa diterapkan ke file aslinya.
- **Pertahanan berlapis:** konfigurasi JSON penting di konteks source yang gagal di-parse kini menghasilkan catatan di laporan, tidak lagi dianggap bersih diam-diam.
- **Versi paket `0.1.1`:**
  - Belum dipublikasikan; publish dilakukan pemilik proyek setelah audit.
  - GitHub Action tetap memakai `0.1.0` sampai `0.1.1` terbit.
- **Tes:** 338 kasus. Keenam fixture tidak berubah verdict-nya.

## Perbaikan R-84: bypass lewat symlink (5 Des 2026) · masuk `friskr@0.1.1`

- **Ditemukan oleh Kiro (audit kedua), diperbaiki oleh Claude Code:**
  - `CLAUDE.md`, `.mcp.json`, `package.json`, dan file sensitif lain yang berupa symlink atau hard link dulu dilewati diam-diam.
  - Akibatnya instruksi jahat di file target lolos dengan 0 temuan.
- **Perbaikan:**
  - Link dengan path sensitif kini diperiksa lewat file targetnya, bila target berada di dalam repo. Semua ini dilakukan di memori.
  - Target di luar repo menghasilkan catatan. Link dengan nama biasa tetap dilewati.
- **Pengujian:** probe Kiro kini memberi temuan yang sama untuk symlink dan file asli.
- **Tes:** 342 lulus, 1 dilewati (symlink folder lokal di Windows tanpa hak symlink).
- **Belum:** B-2 (pesan error jaringan) belum diubah.

## Aturan Pastebin dipersempit (6 Des 2026)

- **Pemicu:** scan `pwnxotus/DIGI-NETRA` (toolkit OSINT). `M1-EXFIL-ENDPOINT` menandai `pastebin.com/`, padahal kodenya hanya membaca paste publik dari hasil pencarian.
- **Perubahan:** Pastebin kini hanya ditandai bila berupa API posting (`pastebin.com/api/`) atau ID paste yang tertanam di kode (`pastebin.com/raw/Xy12AbCd`), karena itu cara mengunduh payload tahap kedua. Domain tanpa ID tidak ditandai.
- **Hasil:** DIGI-NETRA dari 52 menjadi 60/100. Verdict tetap DANGEROUS karena Google API key asli ter-commit di `main/Numbercheck.py`. Fixture tidak berubah.
- **Tes:** 343 lulus, 1 dilewati.

## Perbaikan audit #7 (6 Des 2026) · masuk `friskr@0.1.1`

Audit #7 dijalankan Kiro (auditor baru mulai putaran ini). Status R-85 s.d. R-91 ada di `docs/REVIEW.md`; ketujuhnya diperbaiki.
- **Link (R-85, R-86, R-90, R-91):**
  - Link ke folder (`.claude`, `.kiro`, `.github/workflows`) kini diperiksa lewat isi folder targetnya, termasuk junction Windows.
  - Semua path yang dibaca aturan agen ikut diperiksa bila berupa link: Kiro steering, `.windsurfrules`, instruksi Copilot, config Claude Desktop, dan lainnya.
  - Link di tarball ditelusuri berantai hingga 8 lompatan. Catatan membedakan target "di luar repo" dan "di dalam repo tapi tidak terbaca".
  - Salinan link dihitung sebagai file aslinya (tanpa penalti ganda) dan tidak diberi patch. Pesan temuannya menyebut link-nya.
- **Exfil (R-88, R-89):**
  - Pastebin kembali ditandai untuk URL yang disusun saat runtime, host berhuruf besar, dan endpoint lama (`raw.php`, `dl/`). Pola DIGI-NETRA tetap tidak ditandai.
  - Ditambahkan 17 situs paste dan file-drop (0x0.st, termbin, paste.ee, catbox, file.io, …).
  - `~/.ssh` di akhir kata kini dikenali, begitu juga upload lewat `nc`, `socat`, dan `/dev/tcp/`.
- **Config gagal di-parse (R-87, keputusan pemilik 6 Des):** config MCP atau setelan Claude Code yang gagal di-parse kini menjadi temuan baru **`CORE-UNPARSED` (high)**, tanpa dependensi baru. `package.json` tetap hanya diberi catatan.
- **Hasil:**
  - Tes: 351 lulus, 1 dilewati.
  - Eval 25 repo: semua verdict dan skor sama. Perubahan jumlah temuan berasal dari OSV online, bukan aturan baru.
  - Keenam fixture tidak berubah.

## Perbaikan audit #7b (6 Des 2026) · masuk `friskr@0.1.1`

- **Sumber:** Kiro tidak bisa menjalankan kode di putaran ini karena sandbox OS-nya memblokir drive repo dan WSL. Kiro mencatat dugaan dari membaca kode, dan Claude Code mereproduksinya. Status R-92 s.d. R-95 ada di `docs/REVIEW.md`. Belum dicek ulang oleh auditor independen.
- **R-92 (high):** link ke folder dengan nama apa pun kini diperiksa lewat isinya: `.github → gh`, `.windsurf → w`, link ke root, target yang diakhiri `/`, dan link di dalam folder yang di-link. Salinan dibatasi oleh batas jumlah file, disertai catatan.
- **R-93 (high, regresi dari R-89):** `mkdir -p ~/.aws && curl …` di Dockerfile tidak lagi menjadi DANGEROUS. Perintah persiapan folder (`mkdir`, `chmod`, `ssh-keyscan`, …) tidak dihitung sebagai membaca kredensial. Pengecualian ini dinilai per perintah, bukan per baris.
- **R-94 (medium):** `CORE-UNPARSED` tidak lagi menandai file kosong, file yang hanya berisi komentar, atau array.
- **R-95 (low):** `temp.sh` dan `file.io` hanya dihitung sebagai URL.
- **Hasil:** tes 356 lulus (1 dilewati). Eval 25 repo: semua verdict dan skor sama. Fixture tidak berubah.

## Rilis `friskr@0.1.1` (6 Des 2026)

- **Terbit di npm pukul 14:30.** Publish dilakukan pemilik proyek. Sesi login npm sempat kedaluwarsa (E404/E401), dan versi ini sempat berstatus staged (E409) sebelum terbit.
  - Shasum di registry `6d5ee305bbb0e03e2d97172c42ba3abb26227a64`, sama dengan build lokal.
- **Isi:** perbaikan R-83 (BOM), R-84 (symlink), audit #7 (R-85 s.d. R-91), audit #7b (R-92 s.d. R-95), dan aturan Pastebin.
- **Diuji dari registry:**
  - `npx friskr@0.1.1 --help` berjalan normal.
  - `package.json` ber-BOM dengan `curl | sh` kini DANGEROUS 60, exit 1. Di `0.1.0` hasilnya SAFE 100.
  - `sindresorhus/slugify` SAFE 98.
- **GitHub Action dan runbook demo kini memakai `0.1.1`.**
