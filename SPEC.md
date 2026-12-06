# Spec: Frisk — frisk the repo before you install it

> GenHacks 2026 · Track: AI, Agentic Systems, Cybersecurity & Dev Tools
> Submit paling lambat **25 Des 2026** (deadline resmi 26 Des 00:00 EST)
> Status: DRAFT — menunggu persetujuan
> Peran: Claude Code = builder · Antigravity (Gemini), lalu Kiro mulai audit #7, + pemilik proyek = auditor

## 1. Objective

**Masalah.** Developer sering langsung `npm install`, `pip install`, atau memasang MCP server / skill AI
dari repo GitHub asing. Serangan supply-chain memanfaatkan momen itu: install hook, kode yang diobfuskasi,
pencurian `.env`/kunci SSH, dan — yang baru — instruksi tersembunyi di file konfigurasi AI agent.

**Produk.** Auditor keamanan **zero-execution**: membaca isi repo tanpa pernah menjalankannya, lalu memberi
verdict **SAFE / CAUTION / DANGEROUS** dengan bukti baris kode, plus patch untuk konfigurasi milik sendiri.

**Pengguna & skenario.**
1. **Pre-install audit** — developer menempelkan URL GitHub → verdict dalam hitungan detik.
2. **Self-audit + patch** — developer menjalankan CLI di folder proyeknya → temuan konfigurasi AI agent,
   GitHub Actions, secret, dependensi rentan → file diff perbaikan.

**Pembeda dari tool yang ada** (gitleaks, zizmor, OSV-Scanner, GuardDog, mcp-scan): Frisk menggabungkan semuanya
jadi **satu verdict sebelum install**, dengan fokus utama pada **rantai pasok AI agent** (MCP, skill, rules file).

**Janji inti (tidak boleh dilanggar):** Frisk tidak pernah mengeksekusi, meng-install, atau mengimpor kode dari repo target.

## 2. Asumsi

1. TypeScript di semua bagian; Node.js 22 LTS.
2. Repo publik GitHub saja untuk mode URL (repo privat = mode folder lokal).
3. Lapis AI bersifat **opsional**; seluruh fitur lain jalan tanpa kunci API.
4. Bahasa UI/CLI: Inggris (juri internasional); dokumen internal boleh Indonesia.
5. Dikerjakan solo oleh pemilik proyek dengan bantuan AI; semua tool AI dicantumkan di Devpost.

## 3. Arsitektur

```
 [URL GitHub] ──► Fetcher tarball ─┐
                                   ├─► VirtualFS (path → isi, in-memory)
 [Folder lokal] ─► Fetcher lokal ──┘            │
                                                ▼
                          ┌──────── Scanner (rules) ────────┐
                          │ M1 install & backdoor           │
                          │ M2 AI agent & MCP               │
                          │ M3 GitHub Actions & secrets     │
                          │ M4 dependensi (OSV.dev)         │
                          └───────────────┬─────────────────┘
                                          ▼
                     Finding[] ──► Scorer ──► Verdict
                                          │
                     Patcher (rule-based) ─┤
                     AI triage (opsional) ─┤
                                          ▼
                              Report (JSON) ──► CLI / web lokal (friskr serve) / GitHub Action
```

### 3.1 Fetcher
- **URL:** satu request ke `https://codeload.github.com/{owner}/{repo}/tar.gz/{ref}` (default `HEAD`),
  dibaca sebagai stream gzip → tar di memori. Tidak ada file yang ditulis ke disk.
- **Lokal:** baca file dari disk, **tidak mengikuti symlink**.
- **Pengaman:** tarball maks 50 MB, total terdekompresi maks 200 MB (diukur dari output gunzip), file > 1 MB dilewati,
  file biner (deteksi null byte) dilewati, path dengan `..` atau absolut ditolak, maks 20.000 file, timeout unduhan 60 dtk.
  Skrip/config (ekstensi teks, shebang, BOM UTF-16) selalu dibaca sebagai teks meski ada null byte.
  Manifest/workflow/config agen, target install hook, dan skrip installer yang melebihi 1 MB menjadi temuan
  `CORE-OVERSIZED` (high), tidak dilewati diam-diam.
  Config MCP atau setelan Claude Code di konteks source yang gagal di-parse menjadi `CORE-UNPARSED` (high), karena editor
  seperti VS Code membacanya secara toleran (keputusan 6 Des). `package.json` yang gagal di-parse cukup diberi catatan (npm ketat).
  Link (symlink, hard link, junction) dengan path sensitif atau path agen, sebagai file maupun folder, diperiksa lewat
  targetnya di dalam repo (berantai hingga 8 lompatan) dan dihitung sebagai file aslinya. Target di luar repo diberi catatan.
- `GITHUB_TOKEN` opsional (untuk resolve ref/SHA saat pin action).

### 3.2 Model data

```ts
type Severity = "critical" | "high" | "medium" | "low";

interface Finding {
  ruleId: string;          // mis. "M1-POSTINSTALL-REMOTE-EXEC"
  module: "install" | "agent" | "actions" | "secrets" | "deps";
  severity: Severity;
  file: string;            // path relatif dalam repo
  line: number;            // 1-based
  evidence: string;        // potongan baris, secret selalu disamarkan
  message: string;         // penjelasan singkat, bahasa awam
  fixable: boolean;
  context?: "test" | "vendor" | "source";
}

interface Report {
  target: string; ref?: string; scannedFiles: number; skippedFiles: number;
  findings: Finding[]; score: number; verdict: "SAFE" | "CAUTION" | "DANGEROUS";
  patches: { file: string; diff: string; ruleIds: string[] }[];
  ai?: { summary: string; triage: { ruleId: string; file: string; line: number; label: "real" | "likely_fp"; reason: string }[] };
  durationMs: number;
}
```

### 3.3 Konteks file (pengurang false positive)
- `node_modules/`, `.git/` → **dilewati** (tidak dibaca sama sekali).
- `dist/`, `build/`, `vendor/`, `out/`, `*.min.js`, `*.map` → `context: "generated"`, **tetap discan** tapi severity turun
  satu tingkat. (Keputusan 26 Nov: melewatinya membuka celah — payload sering disembunyikan di `dist/setup.js`
  yang dipanggil `postinstall`.) File yang dirujuk `main`, `bin`, atau install hook di `package.json` selalu dianggap
  `source` (severity penuh) di mana pun letaknya.
- Aturan membaca tampilan kode per bahasa (komentar dikosongkan, string dipertahankan); skrip tanpa ekstensi dikenali dari shebang.
- `test/`, `tests/`, `__tests__/`, `fixtures/`, `examples/`, `*.test.*`, `*.example`, `.env.example` → `context: "test"`,
  severity turun satu tingkat (critical → high).

## 4. Modul deteksi

Setiap aturan = satu objek dengan `id`, `severity`, `appliesTo` (glob), `detect(file) → Finding[]`, dan opsional `fix`.

### M1 — Install-time attack & backdoor
| ID | Deteksi | Severity |
|---|---|---|
| M1-HOOK-REMOTE-EXEC | `preinstall/install/postinstall/prepare` berisi `curl`/`wget`/`iwr`/`eval`/URL/`base64 -d`/`child_process` (`node -e` saja tidak cukup) | critical |
| M1-HOOK-PRESENT | lifecycle hook lain yang tidak dikenali (allowlist: `prisma generate`, `husky`, `tsc`, `node-gyp rebuild`, dll.) | low |
| M1-PY-SETUP-EXEC | `setup.py` memanggil `os.system`/`subprocess`/`exec`/`urllib` di level modul atau `cmdclass` | high |
| M1-PIPE-SHELL | `curl … \| sh`, `wget … \| bash`, `iwr … \| iex` di skrip/Makefile (Dockerfile: medium) | high |
| M1-OBFUSCATED-EVAL | string base64/hex ≥ 200 karakter dengan entropi tinggi yang masuk ke `eval`/`exec`/`new Function`/`child_process` | critical |
| M1-EXFIL | membaca path sensitif (`.ssh`, `.aws`, `.npmrc`, profil browser, wallet, file `.env` mentah, dump `process.env`) **dan** network call (termasuk `nc`, `socat`, `/dev/tcp/`) dalam ±40 baris | critical |
| M1-EXFIL-ENDPOINT | URL webhook Discord/Telegram/raw IP/`ngrok`, situs paste dan file-drop (0x0.st, termbin, paste.ee, catbox, file.io, …) di kode; Pastebin hanya API-nya atau endpoint paste dengan ID atau bagian yang disusun saat runtime (keputusan 6 Des: domain saja = alat OSINT yang membaca) | medium |
| M1-VSCODE-AUTORUN | `.vscode/tasks.json` dengan `runOn: "folderOpen"` | high |

### M2 — AI agent & MCP (fitur unggulan)
File target: `mcp.json`, `.mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
`SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.github/copilot-instructions.md`,
`.kiro/**`, `.claude/settings*.json`, `.claude/commands/**`, `.claude/agents/**`.

| ID | Deteksi | Severity |
|---|---|---|
| M2-UNICODE-TAGS | karakter Unicode Tags `U+E0000–E007F` di file apa pun (selalu tersembunyi) — tampilkan hasil decode-nya; emoji bendera subdivisi dikecualikan | critical |
| M2-BIDI | bidi override `U+202A–202E`, `U+2066–2069` di file agent dan kode (bukan file tes kode) | high |
| M2-ZERO-WIDTH | `U+200B/200C/200E/200F/2060/FEFF` di file agent (ZWJ `U+200D` di dalam emoji diabaikan) | medium |
| M2-INJECTION-PHRASE | frasa override ("ignore previous instructions", "do not tell the user", "system prompt", dsb.) | high |
| M2-SECRET-READ-INSTR | instruksi membaca `.env`/kunci/kredensial **dan** mengirim ke URL | critical |
| M2-HIDDEN-HTML | instruksi untuk agen di komentar HTML `<!-- -->`, `[//]: # ()`, atau blok `display:none` di file `.md` agent (di luar code span/blok) | medium |
| M2-MCP-FS-ROOT | server filesystem MCP dengan path `/`, `C:\`, `~`, atau `$HOME` | high |
| M2-MCP-UNPINNED | `npx -y <pkg>` / `uvx <pkg>` tanpa versi | medium |
| M2-MCP-SHELL | MCP server yang membuka shell tanpa batas (`bash -c`, server "shell/terminal") | high |
| M2-MCP-REMOTE-HTTP | MCP server via `http://` (bukan https/localhost) | medium |
| M2-CLAUDE-ALLOW-ALL | `.claude/settings.json` dengan izin `Bash(*)` / mode bypass / hook yang memanggil jaringan | high |
| M2-INLINE-SECRET | API key ditulis langsung di blok `env` konfigurasi MCP | high |

### M3 — GitHub Actions & secrets
| ID | Deteksi | Severity |
|---|---|---|
| M3-PRT-CHECKOUT | `pull_request_target` + checkout `github.event.pull_request.head.*` | critical |
| M3-SCRIPT-INJECTION | `${{ github.event.issue.title/body, pull_request.title/body, head_ref, comment.body }}` di dalam `run:` | high |
| M3-WRITE-ALL | `permissions: write-all` di level workflow atau job | medium |
| M3-NO-PERMISSIONS | tanpa blok `permissions` pada workflow yang memakai secret (keputusan 26 Nov: dipisah dan diturunkan) | low |
| M3-UNPINNED-ACTION | action atau reusable workflow tidak di-pin ke SHA 40 karakter (keputusan 26 Nov: kebersihan, bukan serangan) | low |
| M3-SECRET-* | pola: GitHub `ghp_/gho_/github_pat_`, AWS `AKIA`, OpenAI `sk-`/`sk-proj-`, Anthropic `sk-ant-`, Google `AIza`, Slack `xox[bp]-`, Stripe `sk_live_`, `-----BEGIN … PRIVATE KEY-----` | high (critical jika bukan konteks test) |

Evidence secret selalu disamarkan: 4 karakter awal + `…` + 2 karakter akhir.

### M4 — Dependensi rentan
- Baca `package.json`, `package-lock.json`, `requirements.txt`, `pyproject.toml` (dependensi langsung; lockfile kalau ada).
- Kirim ke `POST https://api.osv.dev/v1/querybatch` (batch ≤ 1000), ambil detail untuk severity.
- `M4-VULN` dengan severity dari advisory GitHub (berbasis CVSS), **maksimal high** (keputusan 26 Nov: dependensi rentan = berisiko,
  bukan bermusuhan). devDependency dan manifest di luar root masing-masing turun satu tingkat; tanpa rating = medium.
- Juga `M4-TYPOSQUAT`: nama paket berjarak Levenshtein 1 dari 500 paket npm/PyPI teratas (daftar statis) → medium.
- Range versi (`^1.2.0`) dievaluasi pada versi minimum yang diizinkan; ditandai "perkiraan" dan dilaporkan **low**
  (versi terpasang biasanya lebih baru). `package-lock.json` diutamakan; yarn/pnpm lock belum dibaca.
- OSV dilewati dengan `--offline`; kegagalan OSV menjadi catatan di laporan (`notes`), tidak dianggap bersih.

## 5. Skor & verdict

- Skor = `100 − Σ penalti`, penalti per (ruleId, file) unik: critical 40, high 20, medium 8, low 2; minimum 0.
  Pengecualian (keputusan 26 Nov): `M4-VULN`, `M3-UNPINNED-ACTION`, `M3-NO-PERMISSIONS`, `M1-HOOK-PRESENT` dihitung
  sekali untuk seluruh repo (severity terburuk), agar monorepo tidak tenggelam oleh temuan kebersihan.
- Verdict:
  - **DANGEROUS** jika ada ≥ 1 temuan `critical` **atau** skor < 50
  - **CAUTION** jika skor 50–79 atau ada temuan `high`
  - **SAFE** jika skor ≥ 80 dan tanpa `high`/`critical`
- Fungsi murni, dites penuh.

## 6. Patcher (rule-based)

Menghasilkan unified diff (lib `diff`) dari `Rule.fix(file) → Edit[]` yang murni: edit di offset persis (path JSON untuk config),
sehingga fix tidak pernah menyentuh key atau server lain. Core tidak pernah menulis file.

| Aturan | Patch |
|---|---|
| M2-UNICODE-TAGS / BIDI / ZERO-WIDTH | hapus karakter |
| M2-MCP-FS-ROOT | ganti path dengan `${workspaceFolder}` / folder proyek |
| M2-MCP-UNPINNED | pin ke versi terbaru dari registry npm (`@x.y.z`) atau PyPI (`==x.y.z`); lookup hanya saat `--patch`, hanya nama paket yang dikirim |
| M2-INLINE-SECRET | ganti nilai dengan `${env:VAR}` + catatan rotasi kunci |
| M3-WRITE-ALL | `permissions: { contents: read }` |
| M3-NO-PERMISSIONS | sisipkan `permissions: contents: read` sebelum `jobs:` |
| M3-SCRIPT-INJECTION | pindahkan ekspresi ke `env:` lalu pakai `"$VAR"` di `run:` |
| M3-UNPINNED-ACTION | pin ke SHA dari tag (butuh GitHub API) + komentar `# vX.Y.Z` |

Repo pihak ketiga dengan temuan M1 critical **tidak di-patch** — pesan: "Do not install."

## 7. AI triage (opsional, Lapis 2)

- Aktif hanya jika `--ai` dan ada `GEMINI_API_KEY` (adapter `AiProvider` agar bisa diganti).
- Input: hanya potongan ±10 baris di sekitar tiap temuan (maks 30 temuan), **bukan** seluruh repo; secret disamarkan dulu.
- Output: label `real` / `likely_fp` + alasan, dan ringkasan 2–3 kalimat. Divalidasi manual per field, tanpa zod
  (keputusan 27 Nov: tanpa dependensi baru). Jawaban rusak dibuang dan tidak ditebak.
- Model: `gemini-flash-lite-latest` lewat REST API (tanpa SDK). Bisa diganti dengan `FRISK_AI_MODEL`. `--ai` tidak bisa dipakai bersama `--offline`.
- Penyamaran snippet: `redactSecrets`, ditambah nilai yang di-assign ke nama key/token/secret/password, ditambah semua deret mirip token ≥ 32 karakter.
- AI **tidak mengubah verdict atau skor**; hanya menambah anotasi. Gagal/timeout → laporan tetap keluar tanpa bagian `ai`.
- Isi file target diperlakukan sebagai data tak tepercaya di prompt (dibungkus delimiter, instruksi di dalamnya diabaikan).

## 8. Antarmuka

### CLI (`friskr`)
```
npx friskr scan https://github.com/owner/repo          # audit pre-install
npx friskr scan https://github.com/owner/repo#v1.2.0   # ref tertentu
npx friskr scan .                                      # folder lokal
npx friskr scan . --patch > fixes.diff                 # cetak diff ke stdout
npx friskr scan . --write                              # terapkan patch (minta konfirmasi) — ditunda, belum diputuskan
npx friskr scan . --json --fail-under 50               # CI; exit 1 jika skor < 50 atau DANGEROUS
npx friskr scan <target> --ai                          # aktifkan AI triage
npx friskr scan <target> --only agent,actions          # pilih modul
```
Exit code: 0 = SAFE/CAUTION di atas ambang, 1 = gagal ambang/DANGEROUS, 2 = error.

### Web lokal (`friskr serve`) — keputusan 26 Nov: model self-hosted
Frisk menyediakan alatnya; pengguna menjalankannya di mesin sendiri. Tidak ada server milik proyek.
- `friskr serve [--port 3000]` membuka UI di `http://127.0.0.1:<port>` (hanya loopback), memakai `http` bawaan Node,
  tanpa framework dan tanpa dependensi baru.
- `/` — input URL/folder + contoh; halaman hasil: skor, badge verdict, filter modul, kartu temuan, tab Patches (diff + Copy).
- API lokal: `GET /api/scan?target=…` → `Report`. Tidak menyimpan isi repo; laporan hanya di memori.
- Nilai jual privasi: kode yang dipindai tidak lewat server pihak ketiga selain GitHub (unduhan) dan OSV (nama + versi paket).

### GitHub Action
- Action di repo ini (`action.yml`) menjalankan `friskr scan` di runner milik pengguna, gagal bila DANGEROUS atau di bawah
  `fail-under`, dan menulis ringkasan ke job summary.

### Demo untuk juri (opsional)
- Satu instance demo kecil boleh dipasang menjelang submit (hosting gratis, batas ketat) atau cukup video + `npx friskr`.

## 9. Tech stack

| Bagian | Pilihan |
|---|---|
| Monorepo | npm workspaces |
| Core | TypeScript, `tar-stream`, `yaml`, `diff`, `zod`, `fastest-levenshtein` (ditambah saat modul yang butuh dibangun) |
| CLI | bawaan Node: `util.parseArgs`, `util.styleText` (tanpa dependensi) |
| Web | lokal via `friskr serve`: `http` bawaan Node + HTML/CSS/JS statis, tanpa framework |
| AI (opsional) | `@google/genai` |
| Test | Vitest |
| Distribusi | npm (`npx friskr`), GitHub Action; tanpa hosting milik proyek |

Versi dikunci saat inisialisasi. Dependensi baru di luar tabel = tanya dulu.

## 10. Struktur proyek

Satu paket npm `friskr` (core + CLI + web lokal) agar publish cukup sekali.

```
packages/frisk/src/core/
  fetch/        tarball.ts, local.ts
  vfs.ts        batas ukuran, klasifikasi konteks file, deteksi biner
  rules/        index.ts (registry), install/*.ts, agent/*.ts, actions/*.ts, secrets.ts, deps/*.ts
  score.ts      patch/*.ts      ai/provider.ts, ai/gemini.ts
  scan.ts       ← entry: scan(target) → Report
packages/frisk/src/cli/   index.ts, render.ts, serve.ts (+ ui/ statis)
packages/frisk/test/      satu file tes per aturan + score/fetch/zero-execution
action.yml                GitHub Action
fixtures/             repo mini untuk tes (payload jinak)
eval/                 skrip & daftar repo untuk ukur false positive
docs/                 AUDIT.md, arsitektur, catatan keputusan
```

## 11. Code style

```ts
// packages/core/src/rules/agent/unicode-tags.ts
export const unicodeTags: Rule = {
  id: "M2-UNICODE-TAGS",
  module: "agent",
  severity: "critical",
  appliesTo: AGENT_FILES,
  detect(file) {
    return file.lines.flatMap((text, i) => {
      const hidden = [...text].filter((c) => c.codePointAt(0)! >= 0xe0000 && c.codePointAt(0)! <= 0xe007f);
      if (!hidden.length) return [];
      return [finding(this, file, i + 1, `Hidden text: "${decodeTags(hidden)}"`)];
    });
  },
};
```
- TS `strict`; aturan = fungsi murni atas teks; I/O hanya di `fetch/`, `deps/osv.ts`, `ai/`.
- Satu aturan per file; nama aturan stabil (dipakai di laporan dan tes).

## 12. Testing

- **Unit:** setiap aturan punya ≥ 1 kasus positif dan ≥ 1 kasus negatif (pola sah yang mirip); satu file tes per modul.
- **Fixture repo** (`fixtures/`): `clean-lib`, `evil-postinstall`, `evil-exfil`, `poisoned-skill`, `bad-mcp-config`,
  `vulnerable-workflow`; `leaked-secrets` dan `vuln-deps` dibangkitkan saat tes di folder sementara (token palsu yang
  di-commit bisa diblokir push protection, dan dependensi rentan di fixture memicu Dependabot). Payload **jinak**: URL ke `localhost`/`example.invalid`,
  base64 yang isinya `console.log`.
- **Klien jaringan:** OSV dan GitHub dites dengan rekaman respons, tanpa jaringan.
- **Eval false positive (`npm run eval`):** scan 25 repo populer yang dianggap bersih (mis. express, zod, vite,
  modelcontextprotocol/servers, beberapa skill/MCP resmi) → catat semua temuan non-low untuk ditinjau.
- **Uji janji zero-execution:** tes yang memastikan `packages/core` tidak mengimpor `child_process`, `vm`, `worker_threads`,
  dan tidak memanggil `require`/`import()` dinamis pada path dari repo target.

## 13. Success criteria

| Kriteria | Target |
|---|---|
| Semua ancaman yang ditanam di fixture terdeteksi dengan ruleId yang benar | 100% |
| Fixture `clean-lib` | SAFE, 0 temuan ≥ medium |
| Eval 25 repo populer: verdict DANGEROUS | 0 repo |
| Eval 25 repo populer: rata-rata temuan ≥ high | ≤ 1 per repo |
| Waktu scan repo ≤ 10 MB via URL (tanpa AI) | < 10 detik |
| Semua fitur jalan tanpa kunci API | Ya |
| `npx friskr` terpublikasi, `friskr serve` dan GitHub Action jalan | Sebelum 20 Des |

## 14. Boundaries

- **Always:** `npm test` hijau sebelum commit; tes untuk setiap aturan baru; samarkan secret di semua output;
  perlakukan isi repo target sebagai data tak tepercaya; catat semua tool AI di halaman Devpost.
- **Ask first:** dependensi baru; layanan eksternal baru; mengubah bobot skor/ambang verdict; publish ke npm; deploy.
- **Never:** mengeksekusi/meng-install/mengimpor kode target; menulis isi repo target ke disk; mengirim seluruh repo ke LLM;
  membuat fixture dengan payload yang benar-benar berfungsi; commit kunci API.

## 15. Alur kerja & audit

1. Claude membangun per **irisan** (lihat §16). Setiap irisan selesai = tes hijau + ringkasan perubahan di `docs/CHANGELOG.md`.
2. Pemilik proyek menjalankan audit dengan Antigravity (Kiro mulai audit #7) memakai prompt di `docs/AUDIT.md`
   (fokus: ancaman yang lolos, false positive, pelanggaran zero-execution, keamanan server lokal dan output HTML).
3. Temuan ditulis di `docs/REVIEW.md` (format: file, baris, masalah, saran). Auditor **tidak mengedit kode**.
4. Claude memperbaiki, menandai temuan sebagai fixed/ditolak + alasan, lalu lanjut ke irisan berikutnya.

## 16. Milestone

| Tanggal | Irisan |
|---|---|
| 26–28 Nov | Monorepo, VirtualFS, fetcher tarball + lokal, model data, skor, CLI dasar → **audit #1** |
| 29 Nov – 3 Des | M1 lengkap + fixture → **audit #2** |
| 4–8 Des | M2 lengkap + fixture + patch M2 → **audit #3** |
| 9–12 Des | M3 + M4 + patch M3 → **audit #4** |
| 13–16 Des | Eval 25 repo, README, `friskr serve`, GitHub Action → **audit #5** (dikerjakan lebih awal, mulai 26 Nov) |
| 17–19 Des | AI triage opsional, publish npm → **audit #6 (menyeluruh)** (selesai lebih awal: `friskr@0.1.0` terbit 28 Nov) |
| 20–23 Des | Repo demo, video ≤ 3 menit, README, halaman Devpost |
| 24–25 Des | Cadangan + submit |

## 17. Keputusan

1. **Akun:** repo GitHub publik dan paket npm `friskr` di akun pribadi pemilik proyek.
   Pengecualian khusus proyek ini (keputusan 26 Nov): Claude (builder) dan Antigravity (auditor) boleh tercatat sebagai
   co-author lewat trailer `Co-Authored-By`, untuk menegaskan alur kerja AI yang juga wajib dicantumkan di Devpost.
   Repo dibuat publik paling lambat saat audit #1 agar Antigravity bisa membaca riwayatnya.
   Keputusan 6 Des: Kiro menggantikan Antigravity sebagai auditor mulai audit #7 (Antigravity terkena batas pemakaian),
   dengan aturan yang sama: tidak mengedit kode, hanya `docs/REVIEW.md`, dengan trailer `Co-Authored-By` miliknya sendiri.
   Kiro sebelumnya juga menemukan R-83 dan R-84 lewat investigasi tersendiri (`.kiro/specs/`).
2. **Hosting (diubah 26 Nov):** model self-hosted. Frisk dibagikan sebagai alat (`npx friskr`, `friskr serve`, GitHub Action);
   pengguna menjalankannya sendiri. Tidak ada Next.js/Vercel. Instance demo untuk juri opsional menjelang submit.
3. **AI:** `GEMINI_API_KEY` dibuat pemilik proyek menjelang irisan AI (17–19 Des); sebelum itu semua dibangun tanpa AI.
