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
