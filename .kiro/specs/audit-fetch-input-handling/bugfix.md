# Bugfix Requirements Document

## Introduction

Tahap 1 audit bug di frisk. Cakupan: `packages/frisk/src/core/fetch/tarball.ts`, `packages/frisk/src/core/fetch/local.ts`, dan cara `packages/frisk/src/cli/index.ts` (lewat `scan.ts:99-101`) meneruskan argumen URL/folder ke fetch. Tidak ada kode sumber yang diubah.

Hasil: 2 bug terbukti (dampak turun), 3 dugaan yang tidak terbukti. Area lain sudah diperiksa dan tidak menghasilkan bug (lihat bagian "Diperiksa, tidak ada bug" di bawah).

**Cara menjalankan reproduksi** (semua di `.kiro/specs/audit-fetch-input-handling/repro/`):
1. `cd packages/frisk && npx tsc -p . --outDir ../../.kiro/specs/audit-fetch-input-handling/repro/build` (build ke folder terpisah, `src` dan `dist` tidak disentuh).
2. `cd ../../.kiro/specs/audit-fetch-input-handling/repro && node probe.mjs`

Keluaran saat audit (Node 24.22.1, Windows):
```
A real file   -> high:M2-BIDI, medium:M2-ZERO-WIDTH | skipped 0
A symlink     -> (no findings) | skipped 1
B network error -> "fetch failed"
C stalled body -> Error "Download timed out after 120 s"
D junction    -> files [ 'real/x.js' ] skipped 1
```
Baris C dan D adalah kontrol yang berperilaku benar. Tes relevan: `npx vitest run test/fetch.test.ts` lulus 24/24.

### Bug terbukti (urut dampak)

**B-1 (medium): file sensitif berupa symlink dilewati diam-diam, hasilnya bisa SAFE.**
- Lokasi: `tarball.ts:84-88` (entri non-`file` hanya dihitung `skipped`) dan `local.ts:23-26` (`!entry.isFile()` hanya `skipped++`).
- Reproduksi: `probe.mjs` bagian A. Tarball berisi `r/CLAUDE.md` (symlink ke `docs/notes.md`) dan `r/docs/notes.md` (isi `fixtures/poisoned-skill/CLAUDE.md`). Sebagai file biasa, `CLAUDE.md` menghasilkan `M2-BIDI` (high) dan `M2-ZERO-WIDTH`. Sebagai symlink, hasilnya 0 temuan. `docs/notes.md` tidak diperiksa aturan agen karena aturan memilih file berdasarkan nama (`isInstructionFile`).
- Dampak: AI agent dan git mengikuti symlink `CLAUDE.md`, `.mcp.json`, atau `.claude/settings.json` di repo yang di-clone, sedangkan frisk tidak memeriksa isinya. Hanya angka `skippedFiles` yang naik, tanpa catatan atau temuan. Jalur `fetchGitHub` terkena karena tarball GitHub menyimpan symlink git.
- Batasan: pada Windows tanpa hak symlink, `fs.symlinkSync` gagal `EPERM`, jadi reproduksi memakai `readTarball`. Jalur `readLocal` memakai logika yang sama (`Dirent.isFile()` false untuk symlink) tetapi tidak direproduksi di mesin ini. R-7 menolak mengikuti symlink pada folder akar saja, dan tidak membahas symlink file di dalam folder. Komentar "Symlinks are never followed" menunjukkan menolak mengikuti itu disengaja, jadi perbaikan yang masuk akal adalah memberi catatan atau temuan saat symlink menunjuk ke path sensitif, bukan mengikutinya.

**B-2 (low): kegagalan jaringan hanya menampilkan "fetch failed".**
- Lokasi: `tarball.ts:48-50` (catch hanya mengubah `TimeoutError`, error lain dilempar ulang) diteruskan oleh `cli/index.ts` yang mencetak `err.message`.
- Reproduksi: `probe.mjs` bagian B. `fetch` ditiru melempar `TypeError("fetch failed")` dengan `cause` `ENOTFOUND codeload.github.com`. Hasilnya `friskr: fetch failed` dengan exit 2. Penyebabnya hilang dan tidak ada petunjuk DNS, TLS, atau offline. Bagian B memakai tiruan `fetch`, bukan jaringan mati sungguhan, karena jaringan di mesin audit aktif.

## Bug Analysis

### Current Behavior (Defect)

1.1 WHEN repo (tarball GitHub atau folder lokal) berisi symlink bernama file sensitif (misalnya `CLAUDE.md`, `.mcp.json`) yang menunjuk ke file lain di repo THEN the system melewatinya hanya dengan `skipped++`, tidak memeriksa isinya, dan tidak membuat temuan atau catatan, sehingga payload bisa lolos dengan 0 temuan.

1.2 WHEN `fetch` ke `codeload.github.com` gagal di level jaringan (DNS, koneksi ditolak, TLS) THEN the system melaporkan hanya `friskr: fetch failed` tanpa penyebab, host, atau saran.

### Expected Behavior (Correct)

2.1 WHEN repo berisi symlink atau hard link yang namanya cocok dengan path sensitif (`isSensitivePath`) THEN the system SHALL tetap tidak mengikuti link, tetapi SHALL menampilkan catatan atau temuan yang menyebut path link dan targetnya agar hasil tidak tampak bersih.

2.2 WHEN `fetch` gagal di level jaringan THEN the system SHALL melaporkan error yang menyertakan penyebab dari `err.cause` (misalnya `ENOTFOUND codeload.github.com`) dan tetap keluar dengan kode 2.

### Unchanged Behavior (Regression Prevention)

3.1 WHEN symlink tidak bernama path sensitif THEN the system SHALL CONTINUE TO melewatinya dan menghitungnya di `skippedFiles`.

3.2 WHEN tarball atau folder berisi file biasa THEN the system SHALL CONTINUE TO membaca dan memindainya dengan hasil yang sama seperti sekarang.

3.3 WHEN download macet atau melewati batas waktu THEN the system SHALL CONTINUE TO melaporkan `Download timed out after 120 s`.

3.4 WHEN GitHub mengembalikan 404 atau status non-OK, atau `content-length` melebihi batas THEN the system SHALL CONTINUE TO melaporkan pesan yang ada sekarang.

3.5 WHEN folder berisi junction atau symlink direktori THEN the system SHALL CONTINUE TO tidak masuk ke dalamnya (dikonfirmasi pada junction Windows).

### Dugaan (tidak terbukti, bukan bagian requirement di atas)

- **Redirect ke host lain / SSRF:** `fetch` mengikuti redirect secara default (`tarball.ts:39`), tetapi host awal selalu `codeload.github.com` dan owner/repo/ref divalidasi (R-2). Tidak ada cara memicu redirect ke host lain tanpa kendali atas GitHub. Tidak terbukti.
- **Ref berisi karakter ter-encode persen (`tree/feat%2Fx`):** `fetchGitHub` melakukan `encodeURIComponent` pada `%`, sehingga URL menjadi `feat%252Fx`. CLI memang mengembalikan `Repository or ref not found: ...@feat%2Fx`, tetapi tidak ada branch dengan nama itu di repo uji, jadi tidak bisa dibuktikan bahwa branch asli gagal. Sub-folder (`/tree/main/test`) juga dibaca sebagai ref dan menghasilkan pesan "ref not found" yang kurang jelas. Ini batasan UX, bukan bug terbukti.
- **Folder lokal dengan subfolder tak terbaca (`EPERM`/`EACCES`):** `readdir` di `local.ts:12` melempar dan membatalkan seluruh scan. Tidak direproduksi, dan gagal keras lebih aman daripada hasil parsial. Kedalaman dan jumlah entri tanpa batas sudah ditolak di R-7.

### Diperiksa, tidak ada bug

Path traversal dan nama entri (`isUnsafePath` pada nama mentah dan sisa path, R-5), symlink/hardlink tidak diekstrak ke disk (data hanya dibaca di memori), batas total, per file, dan jumlah file (byte gunzip diukur, R-3), validasi URL dan segmen `.`/`..` (R-2, tes `fetch.test.ts`), timeout termasuk body yang macet (bagian C), pembatalan body saat `content-length` terlalu besar, serta junction Windows di `readLocal` (bagian D). Entri tar yang hanya dapat dibuat lewat `readTarball` langsung (tipe `contiguous-file`, dua folder teratas, entri tanpa folder) tidak terjangkau dari CLI karena tarball GitHub selalu satu folder, jadi tidak dilaporkan. Perbaikan BOM UTF-8 (R-83) tidak diulang.
