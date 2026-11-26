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
