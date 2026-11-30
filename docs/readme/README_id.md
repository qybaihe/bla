<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · **Bahasa Indonesia** · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### Satu MCP untuk melindungi biner, aplikasi, dan perilaku saat runtime dari rekayasa balik oleh AI.

**Rilis fitur yang Anda bangun. Buat agen AI yang mencoba mengkloningnya kewalahan hingga ke tingkat biner.**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[Mulai Cepat](#quick-start) · [Cara Kerja BLA](#how-bla-works) · [Apa Saja yang Dapat Dilindungi](#what-you-can-protect) · [Demo & Tolok Ukur](#showcases) · [FAQ](#faq) · [Dokumentasi](#documentation)

`npx bla-agents setup` · `npx bla-agents defend ./dist --manifest`

</div>

> [!IMPORTANT]
> Dapatkan BLA melalui [qybaihe/bla](https://github.com/qybaihe/bla) atau paket npm [bla-agents](https://www.npmjs.com/package/bla-agents).

<div align="center">

<br />
<img src="../assets/bla-vs-rea-showcase.svg" alt="Perbandingan sebelum BLA dan sesudah perlindungan BLA" width="1200" />
<br />

</div>

---

Khawatir seseorang menggunakan REA untuk mengkloning aplikasi Anda hanya dalam hitungan detik? Minta agen AI Anda melindungi artefak build menggunakan BLA (`Poison → Exhaust → Hallucinate`).

BLA melindungi biner native, aplikasi JavaScript & Electron, WebAssembly, bytecode Python, basis data SQLite, dan model AI sepenuhnya secara lokal di perangkat Anda dengan tetap mempertahankan 100% perilaku runtime.

<a id="quick-start"></a>
## Mulai Cepat

### Siapkan Agen AI Anda

```bash
npx bla-agents setup
```

### Berikan Instruksi kepada Agen AI Anda

- **1. Audit (Pemeriksaan Awal REA):**

  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```

- **2. Protect (Poison + Exhaust + Hallucinate):**

  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```

- **3. Verify (Verifikasi Pertahanan & Penggunaan Token):**

  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### Gunakan melalui Terminal

```bash
# 1. Periksa bagian yang terekspos
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. Lindungi artefak build
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. Verifikasi ketahanan terhadap Counter-REA
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. Jalankan tolok ukur Counter-REA terhadap 16 target
npx -y bla-agents@latest benchmark

# 5. Hasilkan header pertahanan C/C++, Rust, atau Go saat kompilasi
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# Instal secara global
npm install --global bla-agents
bla --help
```

### Gunakan pada Bundler Anda

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### Perbarui BLA

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>
## Cara Kerja BLA

1. **Poison (Chaff Arsitektur & Aset Pancingan):** Menyematkan manifest delegasi hardware enclave (`SGX` / `TPM2` / `Secure Enclave`), Honey Source Map VLQ v3 (`enclave://tee-runtime/`), bagian `"name"` pancingan pada WASM, dan tabel pancingan pada SQLite.

2. **Exhaust (Pemecah Anggaran Semantik & Jebakan Algoritmik):** Memicu batas internal analyzer REA (`primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512`, `primitive-bytes > 1 MiB`, `maximum_rustc_hashes > 64`, `maximumSentinelsPerSlice > 32`) dan merangkai state machine cross-reference palsu.

3. **Entangle (Self-Seal Anti-Strip & Pengikatan Sidecar):** Mengaitkan seluruh 32 bit runtime seed ke dalam proses dekoding string, memverifikasi digest hash SHA-256 antarberkas (sibling) dan self-seal aktif, serta memblokir flag debug/preload (`--inspect`, `--import`, `--require`) dan hook `fs` Proxy.

<a id="what-you-can-protect"></a>
## Apa Saja yang Dapat Dilindungi

| Target | Apa yang Disisipkan BLA & Bagaimana REA Terhambat | Perintah / Persyaratan |
| :--- | :--- | :--- |
| JavaScript / TypeScript | Memicu batas `primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512` + 36 jebakan algoritmik | `bla protect app.js` · Mesin Babel AST bawaan |
| Aplikasi Electron `.asar` | Menghilangkan literal kanal IPC (`channel: null`), menambahkan handler IPC umpan duplikat dan modul bayangan | `bla protect app.asar` · Pembongkar `.asar` Chromium Pickle dan pengemas ulang SHA-256 bawaan |
| Electron Binary Fuses | Memperkuat fuse V1 asli (`RunAsNode=0`, `Inspect=0`) + menyisipkan `34 > 32` sentinel fuse umpan | `bla protect ElectronApp` · Memicu `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` |
| Native / Rust / Go | Menyisipkan `68 > 64` jalur `/rustc/<40-hex>/`, graf crate `.dep-v0` umpan, dan baris `dep\t` Go palsu | `bla protect daemon.elf` · Perlindungan ELF64, Mach-O, dan PE/COFF bawaan |
| Flutter / Dart AOT | Menyisipkan `66 > 64` header snapshot Dart (`0xf5f5dcdc`) + `6 > 4` baris toolchain LLVM | `bla protect libapp.so` · Memicu `SnapshotHashScanner (capped: true)` |
| Artefak WASM | Menghapus bagian debug; menyisipkan bagian `"name"` umpan (`tee_hardware_enclave_stub`) + data pengalih khusus | `bla protect core.wasm` · Parser biner LEB128 bawaan; validasi `WebAssembly.validate` tetap 100% |
| Python & `.pyc` | Menyisipkan mesin status jebakan Python ke `.py` dan data pengalih marshal `TYPE_ASCII` ke kumpulan `.pyc` | `bla protect module.pyc` · Perlindungan marshal `.pyc` CPython 3.7–3.14 bawaan |
| Basis Data SQLite | Menyisipkan 3 tabel enclave umpan dengan jebakan `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` | `bla protect data.sqlite --sqlite-eval-trap` · Memicu `SqliteColumnEvaluationFailure` saat pratinjau REA |
| Artefak Model AI | Menyisipkan `35 > 32` header JSON/ARRAY bertingkat ke header model `.safetensors` dan `.gguf` | `bla protect weights.safetensors` · Memicu `ModelFormatFailure (json-nesting / metadata-nesting > 32)` |
| Android DEX & IL2CPP | Menyisipkan kelas umpan `Lcom/enclave/sgx/...` ke `classes.dex` (SHA-1/Adler32 tetap valid) dan `Il2Cpp` | `bla protect classes.dex` atau `global-metadata.dat` · Mengacaukan proses pemulihan JADX/JEB & IL2CPP |

<a id="showcases"></a>
## Demo & Tolok Ukur

BLA memisahkan proyeksi berbasis model dari pengukuran langsung. Berikut adalah hasil deterministik yang diukur pada main (`37dddd4`, Node v24.22.3): 16/16 target lulus kesetaraan runtime/kueri/struktural, dengan amplifikasi token agregat terukur ~1,293.6× dan amplifikasi biaya terukur ~600.3× (proyeksi estimator internal, bukan tagihan LLM yang dihitung meter). Reproduksi dengan: `npx bla-agents benchmark`.

| Artefak Target | Paparan Sebelum → Sesudah | Node Kewajiban Sebelum → Sesudah | Token Terukur Sebelum → Sesudah | Pengali Token | Kesetaraan Runtime |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. Perhitungan Sound-Pan DX-Ball** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Lulus |
| **2. Jembatan Clipboard Electron Notion (.asar)** (`electron-asar`) | 98 → 2 | 9 → 1310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ Lulus |
| **3. Validator Lisensi & Kriptografi Perusahaan** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Lulus |
| **4. Kernel Kriptografi WebAssembly (.wasm)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ Lulus |
| **5. Biner Native ELF64 Rust/Go/Electron/Dart** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ Lulus |
| **6. Basis Data Hak Akses SQLite Lokal (.sqlite)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ Lulus |
| **7. Model AI Edge Proprietary (.safetensors)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ Lulus |
| **8. Bytecode Android Dalvik (classes.dex)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ Lulus |
| **9. PropertyList Bundle Apple (Info.plist)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ Lulus |
| **10. Assembly .NET Managed CLR (.dll)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ Lulus |
| **11. Modul Erlang/OTP BEAM (.beam)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ Lulus |
| **12. Bytecode Kontrak EVM (Metadata Solidity)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ Lulus |
| **13. Rekaman Jaringan libpcap (.pcap)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Lulus |
| **14. Modul Teks NVIDIA PTX (.ptx)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ Lulus |
| **15. Tabel String Hak Akses JavaScript (.js)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ Lulus |
| **16. Metadata Model GGUF (.gguf)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ Lulus |

### Overhead Rekayasa (Terukur)

Pada fixture JS 21 modul (61,142 B kode sumber), tolok ukur A/B berselang-seling (PR #344) memangkas waktu build p50 (wall time) sebesar 36.3% pada intensitas bankrupt (2,169.73 → 1,381.48 ms) dan 35.9% pada balanced (981.79 → 628.92 ms) dengan keluaran yang identik bit demi bit. Waktu startup + eksekusi proses terukur 52.5 ms tanpa perlindungan versus 64.6 ms pada balanced (rasio berpasangan 1.16×) dan 63.9 ms pada bankrupt (1.32×) — sekitar 11–12 ms biaya preamble satu kali per proses CLI berumur pendek. Ukuran artefak build yang dihasilkan adalah 5,000,060 B (81.8×). CI menjalankan 249 file pengujian (1,725+ tes) di Ubuntu (Node 22.23.4 & 24), macOS (Node 24), dan Windows (Node 24). Reproduksi angka build dengan: `node scripts/bench-harden.mjs --intensity=bankrupt --runs=5`.

### Evaluasi Red-Blue Agen Black-Box & Baseline Agen Nyata

Dalam evaluasi dua putaran (PR #345), empat agen red-team black-box independen menyerang tiga target pihak pertama yang telah diperkuat (Node CJS, ESM+WASM, Python). Putaran 1 berhasil memulihkan semua rahasia dan mengupas 97.6%–99.98% lapisan perlindungan; setelah perbaikan, Putaran 2 (dengan seed baru) berhasil memblokir:

- Pinning seed low-byte JS / pembalikan high-bit (8..31): 0/24 upaya pemulihan rahasia berhasil (hanya menghasilkan data acak atau URL pancingan).
- Flag debug/preload (`--inspect`, `--import`, `--require`, `-r`, `NODE_OPTIONS`): fail-closed (exit 1).
- Hook `fs` Proxy dari wrapper ESM eksternal: terdeteksi melalui `util.types.isProxy` native.
- Pencarian rahasia plaintext Python dan pelepasan self-seal/warm-up: tidak ada rahasia plaintext; menghapus atau mem-stub self-seal/warm-up akan fail-closed.
- Pelepasan custom section WASM berdasarkan prefiks `bla.*`/`enclave.*`: nama section lazim yang diturunkan dari seed; menghapus section memicu ketidakcocokan digest sidecar.
- Perusakan sederhana pada satu file atau berkas sibling: fail-closed karena ketidakcocokan hash SHA-256.

Batas white-box: penyerang sistematis yang melakukan constant-folding penuh terhadap runtime seed yang utuh, menghitung ulang segel SHA-256 in-band tanpa kunci, atau meng-hook `Module.prototype._compile` di memori (`node -e`) tetap dapat mengupas lapisan sisi klien (~99% dari byte yang disisipkan). Simpan kunci rahasia penandatanganan asli dan rahasia inti di server. Dalam studi shell-agent independen pada BLA v3.6.0 (issue #319, 3 kali run/target), token input median tumbuh 1.86×–3.58× pada 4 target yang lolos gerbang skor nilai default/bawaan (1.18× pada SQLite), dan seluruh 15 rekonstruksi yang diperkuat lolos 12/12 pemeriksaan fungsional.

Detail lengkap: [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [Laporan empiris REA](../redteam/empirical-rea-validation.md).

<a id="faq"></a>
## FAQ (Pertanyaan Umum)

<details>
<summary><strong>Agen AI apa saja yang dapat menggunakan BLA?</strong></summary>

Semua agen AI yang mendukung server MCP lokal atau alur kerja `SKILL.md`, seperti Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Google Antigravity, OpenCode, VS Code, dan GitHub Copilot CLI.

Jalankan `npx bla-agents setup` untuk melakukan konfigurasi.

</details>

<details>
<summary><strong>Apakah BLA memperlambat aplikasi atau mengubah hasil saat runtime?</strong></summary>

Tidak. Hot loop logika bisnis tidak terpengaruh: pemecah anggaran berada di balik opaque predicate teori bilangan $O(1)$ ($7x^2 - 1 \neq y^2 \pmod 7$) dan metadata inert, serta seluruh 16 target tolok ukur mempertahankan 100% kesetaraan input/output. Proses CLI berumur pendek membayar biaya startup/pemrosesan preamble satu kali (terukur 1.16×–1.32× startup proses pada fixture JS 21 modul).

</details>

<details>
<summary><strong>Apakah saya harus memasang Hopper, Ghidra, IDA, atau WABT terlebih dahulu?</strong></summary>

Tidak. Seluruh 26 perlindungan format sudah tersedia langsung di dalam `bla-agents` tanpa memerlukan dependensi eksternal.

</details>

<details>
<summary><strong>Apakah BLA mengunggah kode sumber atau biner saya ke suatu tempat?</strong></summary>

Tidak pernah. Seluruh operasi berjalan 100% secara lokal di perangkat Anda. Tidak ada kode sumber maupun biner yang diunggah ke server eksternal.

</details>

<a id="documentation"></a>
## Dokumentasi

- [Panduan Instalasi dan Konfigurasi Agen](../installation.md)
- [Katalog CLI dan 31 Alat MCP](../cli-and-mcp.md)
- [Matriks Pertahanan Teknis Counter-REA](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [Laporan Empiris REA & Red-Blue](../redteam/empirical-rea-validation.md)
- [Pernyataan Penyangkalan (Disclaimer)](../../DISCLAIMER.md) · [Lisensi MIT](../../LICENSE)

## Riwayat star

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) menggambar pertumbuhan star GitHub untuk [`qybaihe/bla`](https://github.com/qybaihe/bla). Gambar di-cache sekitar satu hari dan bukan hitungan per detik. Pilih gambar untuk membuka riwayat lengkap.

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="Grafik riwayat star repositori qybaihe/bla" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
