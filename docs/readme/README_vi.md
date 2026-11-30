<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · **Tiếng Việt** · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### Một MCP duy nhất để bảo vệ tệp nhị phân, ứng dụng và hành vi runtime trước các tác nhân AI dịch ngược.

**Bảo vệ tính năng bạn xây dựng. Làm mù các tác nhân AI đang cố sao chép nó ngay từ cấp độ nhị phân.**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[Bắt đầu nhanh](#quick-start) · [Cách BLA hoạt động](#how-bla-works) · [Những gì bạn có thể bảo vệ](#what-you-can-protect) · [Showcase & Benchmark](#showcases) · [Câu hỏi thường gặp (FAQ)](#faq) · [Tài liệu](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> Cài đặt BLA từ [qybaihe/bla](https://github.com/qybaihe/bla) hoặc gói npm [bla-agents](https://www.npmjs.com/package/bla-agents).

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="Before BLA vs After npx bla-agents protect" width="1200" />

<br />

</div>

---

Bạn lo ngại ai đó dùng REA để sao chép ứng dụng của mình chỉ trong vài giây? Hãy yêu cầu tác nhân AI của bạn bảo vệ tệp xây dựng bằng BLA (`Poison → Exhaust → Hallucinate`).

BLA bảo vệ các tệp nhị phân gốc, ứng dụng JavaScript và Electron, WebAssembly, Python bytecode, cơ sở dữ liệu SQLite và mô hình AI hoàn toàn trên máy cục bộ, đồng thời giữ nguyên 100% hành vi khi chạy (runtime).

<a id="quick-start"></a>

## Bắt đầu nhanh

### Thiết lập tác nhân

```bash
npx bla-agents setup
```

### Yêu cầu tác nhân

- **1. Audit (Kiểm tra trước khi phát hành với REA):**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. Protect (Poison + Exhaust + Hallucinate):**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. Verify (Xác minh phòng thủ & mức tiêu thụ token):**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### Sử dụng Terminal

```bash
# 1. Kiểm tra các phần đang bị lộ
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. Bảo vệ tệp xây dựng
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. Xác minh khả năng chống lại Counter-REA
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. Chạy benchmark Counter-REA trên 16 mục tiêu
npx -y bla-agents@latest benchmark

# 5. Xuất tệp header phòng thủ C/C++, Rust hoặc Go lúc biên dịch
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# Cài đặt toàn cục
npm install --global bla-agents
bla --help
```

### Tích hợp Bundler

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### Cập nhật BLA

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## Cách BLA hoạt động

1. **Poison (Nhiễu loạn kiến trúc & Tài sản mồi):** Nhúng các manifest ủy quyền cho enclave phần cứng (`SGX` / `TPM2` / `Secure Enclave`), Honey Source Map VLQ v3 (`enclave://tee-runtime/`), các section `"name"` mồi trong WASM và các bảng mồi trong SQLite.
2. **Exhaust (Phá vỡ ngân sách ngữ nghĩa & Bẫy thuật toán):** Kích hoạt các giới hạn phân tích nội bộ của `REA` (`primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512`, `primitive-bytes > 1 MiB`, `maximum_rustc_hashes > 64`, `maximumSentinelsPerSlice > 32`) và dệt các máy trạng thái tham chiếu chéo (xref) giả.
3. **Entangle (Tự niêm phong chống gỡ bỏ & Liên kết Sidecar):** Gắn kết toàn bộ 32 bit của seed runtime vào quá trình giải mã chuỗi, xác minh các giá trị băm (hash) SHA-256 của tệp đi kèm (sibling) cùng cơ chế tự niêm phong trực tiếp, đồng thời chặn các cờ gỡ lỗi/nạp trước (`--inspect`, `--import`, `--require`) và các hook `fs` Proxy.

<a id="what-you-can-protect"></a>

## Những gì bạn có thể bảo vệ

| Mục tiêu | Những gì BLA tiêm vào & cách REA thất bại | Lệnh / yêu cầu |
| :--- | :--- | :--- |
| JavaScript / TypeScript | Kích hoạt `primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512` + 36 bẫy thuật toán | `bla protect app.js` · Công cụ Babel AST tích hợp sẵn |
| Ứng dụng Electron `.asar` | Loại bỏ dạng literal của kênh IPC (`channel: null`), thêm các handler IPC mồi trùng lặp & module bóng ma | `bla protect app.asar` · Trình giải nén `.asar` Chromium Pickle & bộ đóng gói lại SHA-256 tích hợp sẵn |
| Fuse nhị phân Electron | Gia cố các fuse V1 thực tế (`RunAsNode=0`, `Inspect=0`) + tiêm `34 > 32` sentinel fuse mồi | `bla protect ElectronApp` · Kích hoạt `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` |
| Native / Rust / Go | Tiêm `68 > 64` đường dẫn `/rustc/<40-hex>/`, đồ thị crate `.dep-v0` mồi & các dòng `dep\t` của Go | `bla protect daemon.elf` · Lớp bảo vệ ELF64, Mach-O và PE/COFF tích hợp sẵn |
| Flutter / Dart AOT | Tiêm `66 > 64` header snapshot Dart (`0xf5f5dcdc`) + `6 > 4` dòng toolchain LLVM | `bla protect libapp.so` · Kích hoạt `SnapshotHashScanner (capped: true)` |
| Tệp WASM | Xóa các section debug; tiêm section `"name"` mồi (`tee_hardware_enclave_stub`) + chaff tùy chỉnh | `bla protect core.wasm` · Bộ phân tích nhị phân LEB128 tích hợp sẵn; `WebAssembly.validate` đạt 100% |
| Python & `.pyc` | Tiêm máy trạng thái bẫy Python vào `.py` & chaff marshal `TYPE_ASCII` vào các pool `.pyc` | `bla protect module.pyc` · Lớp bảo vệ marshal `.pyc` CPython 3.7–3.14 tích hợp sẵn |
| Cơ sở dữ liệu SQLite | Tiêm 3 bảng mồi enclave với bẫy `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` | `bla protect data.sqlite --sqlite-eval-trap` · Kích hoạt `SqliteColumnEvaluationFailure` khi REA xem trước |
| Tệp mô hình AI | Tiêm `35 > 32` header JSON/ARRAY lồng nhau vào header mô hình `.safetensors` và `.gguf` | `bla protect weights.safetensors` · Kích hoạt `ModelFormatFailure (json-nesting / metadata-nesting > 32)` |
| Android DEX & IL2CPP | Tiêm các lớp mồi `Lcom/enclave/sgx/...` vào `classes.dex` (SHA-1/Adler32 hợp lệ) & `Il2Cpp` | `bla protect classes.dex` hoặc `global-metadata.dat` · Làm nhiễu quá trình khôi phục của JADX/JEB & IL2CPP |

<a id="showcases"></a>

## Showcase & Benchmark

BLA tách bạch các dự phóng mô hình hóa khỏi các phép đo thực tế. Dưới đây là kết quả xác định (deterministic) đo trên nhánh main (`37dddd4`, Node v24.22.3): 16/16 mục tiêu đạt yêu cầu tương đương về runtime/truy vấn/cấu trúc, với mức khuếch đại token tổng hợp theo mô hình ~1,293.6× và mức khuếch đại chi phí theo mô hình ~600.3× (dự phóng từ bộ ước lượng nội bộ, không phải hóa đơn LLM thực tế). Tái hiện bằng lệnh: `npx bla-agents benchmark`.

| Tệp mục tiêu | Mức lộ thông tin Trước → Sau | Số nút nghĩa vụ Trước → Sau | Token mô hình hóa Trước → Sau | Hệ số nhân Token | Tương đương Runtime |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. Tính toán Sound-Pan DX-Ball** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Đạt |
| **2. Cầu nối Clipboard Electron của Notion (.asar)** (`electron-asar`) | 98 → 2 | 9 → 1310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ Đạt |
| **3. Trình xác thực Giấy phép & Mật mã Doanh nghiệp** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Đạt |
| **4. Nhân Mật mã WebAssembly (.wasm)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ Đạt |
| **5. Tệp nhị phân Native ELF64 Rust/Go/Electron/Dart** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ Đạt |
| **6. Cơ sở dữ liệu Bản quyền SQLite cục bộ (.sqlite)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ Đạt |
| **7. Mô hình AI Edge độc quyền (.safetensors)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ Đạt |
| **8. Mã bytecode Android Dalvik (classes.dex)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ Đạt |
| **9. PropertyList gói ứng dụng Apple (Info.plist)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ Đạt |
| **10. Assembly .NET Managed CLR (.dll)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ Đạt |
| **11. Module Erlang/OTP BEAM (.beam)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ Đạt |
| **12. Bytecode hợp đồng EVM (metadata Solidity)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ Đạt |
| **13. Bản ghi gói tin mạng libpcap (.pcap)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Đạt |
| **14. Module văn bản NVIDIA PTX (.ptx)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ Đạt |
| **15. Bảng chuỗi bản quyền JavaScript (.js)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ Đạt |
| **16. Metadata mô hình GGUF (.gguf)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ Đạt |

### Chi phí kỹ thuật (Đo thực tế)

Trên bộ fixture JS 21 module (61,142 B mã nguồn), phép benchmark A/B xen kẽ (PR #344) đã giảm thời gian chạy build p50 (wall time) đi 36.3% ở mức bankrupt (2,169.73 → 1,381.48 ms) và 35.9% ở mức balanced (981.79 → 628.92 ms) với đầu ra giống hệt từng byte. Thời gian khởi động + thực thi tiến trình đo được là 52.5 ms khi chưa gia cố, so với 64.6 ms ở mức balanced (tỷ lệ ghép cặp 1.16×) và 63.9 ms ở mức bankrupt (1.32×) — tương đương khoảng 11–12 ms chi phí preamble một lần cho mỗi tiến trình CLI ngắn hạn. Kích thước artefact build xuất ra là 5,000,060 B (81.8×). CI chạy 249 tệp kiểm thử (1,725+ bài test) trên Ubuntu (Node 22.23.4 & 24), macOS (Node 24) và Windows (Node 24). Tái hiện các số liệu build bằng lệnh: `node scripts/bench-harden.mjs --intensity=bankrupt --runs=5`.

### Đánh giá Red-Blue với Tác nhân Hộp đen & Đường cơ sở Tác nhân Thực tế

Trong đợt đánh giá hai vòng (PR #345), bốn tác nhân red-team hộp đen độc lập đã tấn công ba mục tiêu nội bộ đã được gia cố (Node CJS, ESM+WASM, Python). Vòng 1 khôi phục được toàn bộ bí mật và gỡ bỏ 97.6%–99.98% lớp bảo vệ; sau khi sửa lỗi, Vòng 2 (với seed mới) đã chặn được:

- Ghim seed byte thấp / lật bit cao (8..31) trong JS: 0/24 lần khôi phục bí mật thành công (chỉ thu được dữ liệu rác hoặc URL mồi).
- Các cờ debug/preload (`--inspect`, `--import`, `--require`, `-r`, `NODE_OPTIONS`): fail-closed (thoát với mã 1).
- Hook `fs` Proxy từ wrapper ESM bên ngoài: bị phát hiện nhờ `util.types.isProxy` gốc.
- Tìm kiếm bí mật dạng plaintext trong Python và gỡ bỏ self-seal/warm-up: không còn bí mật dạng plaintext; việc xóa hoặc stub self-seal/warm-up sẽ bị chặn (fail-closed).
- Gỡ bỏ custom section WASM theo tiền tố `bla.*`/`enclave.*`: tên section thường được sinh từ seed; việc xóa section sẽ kích hoạt lệch giá trị băm (hash) của sidecar.
- Chỉnh sửa đơn giản trên một tệp hoặc tệp đi kèm (sibling): fail-closed do giá trị băm SHA-256 không khớp.

Giới hạn white-box: một kẻ tấn công có hệ thống, nếu constant-fold hoàn toàn runtime seed còn nguyên vẹn, tính toán lại các con dấu SHA-256 in-band không khóa, hoặc hook `Module.prototype._compile` trong bộ nhớ (`node -e`), vẫn có thể gỡ bỏ lớp bảo vệ phía client (~99% số byte được tiêm vào). Hãy giữ các khóa bí mật thực sự và các bí mật cốt lõi trên máy chủ. Trong một nghiên cứu độc lập về shell-agent trên BLA v3.6.0 (issue #319, 3 lần chạy/mục tiêu), số token đầu vào trung vị tăng 1.86×–3.58× trên 4 mục tiêu vượt qua ngưỡng điểm mặc định (1.18× trên SQLite), và cả 15 bản tái dựng đã gia cố đều vượt qua 12/12 bài kiểm tra chức năng.

Chi tiết đầy đủ: [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [Báo cáo thực nghiệm REA](../redteam/empirical-rea-validation.md).

<a id="faq"></a>

## Câu hỏi thường gặp (FAQ)

<details>
<summary><strong>Những tác nhân AI nào có thể sử dụng BLA?</strong></summary>

Bất kỳ tác nhân nào hỗ trợ MCP server cục bộ hoặc quy trình `SKILL.md` (Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Google Antigravity, OpenCode, VS Code và GitHub Copilot CLI). Chạy `npx bla-agents setup` để thiết lập.

</details>

<details>
<summary><strong>BLA có làm chậm ứng dụng hoặc thay đổi kết quả runtime của tôi không?</strong></summary>

Không. Các vòng lặp xử lý nghiệp vụ chính không bị ảnh hưởng: các bộ phá ngân sách nằm sau các vị từ mờ (opaque predicate) toán học $O(1)$ ($7x^2 - 1 \neq y^2 \pmod 7$) và metadata trơ, đồng thời cả 16 mục tiêu benchmark đều giữ nguyên 100% tính tương đương đầu vào/đầu ra. Các tiến trình CLI ngắn hạn sẽ chịu một khoản chi phí khởi động/phân tích preamble một lần duy nhất (đo được mức tăng thời gian khởi động tiến trình 1.16×–1.32× trên fixture JS 21 module).

</details>

<details>
<summary><strong>Tôi có cần cài đặt Hopper, Ghidra, IDA hoặc WABT không?</strong></summary>

Không. Cả 26 lớp bảo vệ định dạng đều được tích hợp trực tiếp vào `bla-agents` và không yêu cầu bất kỳ phụ thuộc bên ngoài nào.

</details>

<details>
<summary><strong>BLA có tải mã nguồn hoặc tệp nhị phân của tôi lên đâu đó không?</strong></summary>

Không bao giờ. Mọi thao tác đều chạy 100% cục bộ trên máy của bạn.

</details>

<a id="documentation"></a>

## Tài liệu

- [Cài đặt và thiết lập tác nhân](../installation.md)
- [Danh mục CLI và 31 công cụ MCP](../cli-and-mcp.md)
- [Ma trận phòng thủ kỹ thuật Counter-REA](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [Báo cáo thực nghiệm REA & red-blue](../redteam/empirical-rea-validation.md)
- [Tuyên bố miễn trừ trách nhiệm](../../DISCLAIMER.md) · [Giấy phép MIT](../../LICENSE)

## Lịch sử sao

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) vẽ mức tăng sao GitHub của [`qybaihe/bla`](https://github.com/qybaihe/bla). Ảnh được lưu cache khoảng một ngày và không phải bộ đếm theo giây. Chọn ảnh để mở toàn bộ lịch sử.

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="Biểu đồ lịch sử sao của kho qybaihe/bla" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
