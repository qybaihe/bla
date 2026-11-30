<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · **ไทย** · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### หนึ่ง MCP สำหรับปกป้องไบนารี แอปพลิเคชัน และพฤติกรรมรันไทม์จากการทำวิศวกรรมย้อนกลับด้วย AI

**ปกป้องฟีเจอร์ที่คุณสร้าง ทำให้เอเจนต์ AI ที่พยายามลอกเลียนแบบมืดบอดตั้งแต่ระดับไบนารี**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[เริ่มต้นอย่างรวดเร็ว](#quick-start) · [BLA ทำงานอย่างไร](#how-bla-works) · [สิ่งที่คุณปกป้องได้](#what-you-can-protect) · [กรณีศึกษาและผลการทดสอบ](#showcases) · [คำถามที่พบบ่อย (FAQ)](#faq) · [เอกสารประกอบ](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> ติดตั้ง BLA ได้จาก [qybaihe/bla](https://github.com/qybaihe/bla) หรือแพ็กเกจ npm [bla-agents](https://www.npmjs.com/package/bla-agents).

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="Before BLA vs After npx bla-agents protect" width="1200" />

<br />

</div>

---

กังวลว่าจะมีคนใช้ REA เพื่อลอกเลียนแบบแอปของคุณในไม่กี่วินาทีใช่ไหม? สั่งให้เอเจนต์ AI ของคุณปกป้องไฟล์ผลลัพธ์การบิลด์ด้วย BLA (`Poison → Exhaust → Hallucinate`)

BLA ปกป้องไบนารีเนทีฟ แอป JavaScript และ Electron, WebAssembly, Python bytecode, ฐานข้อมูล SQLite และโมเดล AI ทั้งหมดบนเครื่องของคุณ 100% โดยคงพฤติกรรมรันไทม์เดิมไว้ครบถ้วน

<a id="quick-start"></a>

## เริ่มต้นอย่างรวดเร็ว

### ตั้งค่าเอเจนต์ของคุณ

```bash
npx bla-agents setup
```

### สั่งงานเอเจนต์ของคุณ

- **1. Audit (ตรวจสอบความเสี่ยงก่อนบิลด์ด้วย REA):**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. Protect (Poison + Exhaust + Hallucinate):**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. Verify (ตรวจสอบการป้องกันและการใช้โทเคน):**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### ใช้งานผ่านเทอร์มินัล

```bash
# 1. ตรวจสอบส่วนที่เปิดเผย
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. ปกป้องไฟล์ผลลัพธ์การบิลด์
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. ตรวจสอบความต้านทานต่อ Counter-REA
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. รันเบนช์มาร์ก Counter-REA ทั้ง 16 เป้าหมาย
npx -y bla-agents@latest benchmark

# 5. สร้างไฟล์เฮดเดอร์ป้องกัน C/C++, Rust หรือ Go ตอนคอมไพล์
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# ติดตั้งแบบทั่วโลก (global)
npm install --global bla-agents
bla --help
```

### ใช้งานใน Bundler

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### อัปเดต BLA

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## BLA ทำงานอย่างไร

1. **Poison (Chaff ทางสถาปัตยกรรมและแอสเซ็ตหลอก):** ฝังไฟล์ manifest การมอบสิทธิ์ให้ hardware enclave (`SGX` / `TPM2` / `Secure Enclave`), Honey Source Map แบบ VLQ v3 (`enclave://tee-runtime/`), เซกชัน `"name"` หลอกใน WASM และตารางหลอกใน SQLite
2. **Exhaust (ตัวตัดงบประมาณเชิงความหมายและกับดักอัลกอริทึม):** กระตุ้นให้ถึงขีดจำกัดภายในของตัววิเคราะห์ `REA` (`primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512`, `primitive-bytes > 1 MiB`, `maximum_rustc_hashes > 64`, `maximumSentinelsPerSlice > 32`) และสร้างสเตทแมชชีนอ้างอิงข้าม (cross-reference) ปลอม
3. **Entangle (ปิดผนึกตัวเองกันการถอดและผูกไฟล์ Sidecar):** ผูกบิตทั้ง 32 บิตของ runtime seed เข้ากับการถอดรหัสสตริง ตรวจสอบค่าแฮช SHA-256 ของไฟล์คู่ (sibling) และการปิดผนึกตัวเองแบบสด พร้อมบล็อกแฟล็กดีบัก/โหลดล่วงหน้า (`--inspect`, `--import`, `--require`) และฟังก์ชันดัก `fs` Proxy

<a id="what-you-can-protect"></a>

## สิ่งที่คุณปกป้องได้

| เป้าหมาย | สิ่งที่ BLA แทรกและวิธีที่ทำให้ REA วิเคราะห์ไม่สำเร็จ | คำสั่ง / ข้อกำหนด |
| :--- | :--- | :--- |
| JavaScript / TypeScript | กระตุ้น `primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512` + กับดักอัลกอริทึม 36 รายการ | `bla protect app.js` · เอนจิน Babel AST ในตัว |
| แอป Electron `.asar` | ลบ literal ของช่อง IPC (`channel: null`), เพิ่ม handler IPC หลอกซ้ำและโมดูลเงา | `bla protect app.asar` · ตัวแตกไฟล์ `.asar` ด้วย Chromium Pickle และตัวแพ็กกลับ SHA-256 ในตัว |
| Electron Binary Fuses | ปรับปรุง fuse V1 จริง (`RunAsNode=0`, `Inspect=0`) + แทรก sentinel fuse หลอก `34 > 32` รายการ | `bla protect ElectronApp` · กระตุ้น `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` |
| Native / Rust / Go | แทรก `68 > 64` เส้นทาง `/rustc/<40-hex>/`, กราฟ crate `.dep-v0` หลอก และบรรทัด `dep\t` ของ Go | `bla protect daemon.elf` · โล่ป้องกัน ELF64, Mach-O และ PE/COFF ในตัว |
| Flutter / Dart AOT | แทรก `66 > 64` เฮดเดอร์ Dart snapshot (`0xf5f5dcdc`) + `6 > 4` บรรทัด LLVM toolchain | `bla protect libapp.so` · กระตุ้น `SnapshotHashScanner (capped: true)` |
| ไฟล์ WASM | ลบเซกชันดีบัก; แทรกเซกชัน `"name"` หลอก (`tee_hardware_enclave_stub`) + chaff แบบกำหนดเอง | `bla protect core.wasm` · ตัวแปลไบนารี LEB128 ในตัว; ผ่าน `WebAssembly.validate` 100% |
| Python & `.pyc` | แทรกสเตทแมชชีนกับดัก Python ลงใน `.py` และข้อมูล marshal `TYPE_ASCII` แบบ chaff ลงใน pool `.pyc` | `bla protect module.pyc` · โล่ป้องกัน `.pyc` marshal ของ CPython 3.7–3.14 ในตัว |
| ฐานข้อมูล SQLite | แทรกตารางหลอก enclave 3 ตารางพร้อมกับดัก `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` | `bla protect data.sqlite --sqlite-eval-trap` · กระตุ้น `SqliteColumnEvaluationFailure` ขณะ REA แสดงตัวอย่าง |
| ไฟล์โมเดล AI | แทรกเฮดเดอร์ JSON/ARRAY ซ้อนกัน `35 > 32` ระดับลงในส่วนหัวของโมเดล `.safetensors` และ `.gguf` | `bla protect weights.safetensors` · กระตุ้น `ModelFormatFailure (json-nesting / metadata-nesting > 32)` |
| Android DEX & IL2CPP | แทรกคลาสหลอก `Lcom/enclave/sgx/...` ลงใน `classes.dex` (SHA-1/Adler32 ถูกต้อง) และ `Il2Cpp` | `bla protect classes.dex` หรือ `global-metadata.dat` · ทำให้การกู้คืนของ JADX/JEB & IL2CPP สับสน |

<a id="showcases"></a>

## กรณีศึกษาและผลการทดสอบ

BLA แยกการคาดการณ์จากแบบจำลองออกจากการวัดผลจริง ด้านล่างคือผลลัพธ์แบบกำหนดได้ (deterministic) ที่วัดบน main (`37dddd4`, Node v24.22.3): เป้าหมาย 16/16 ผ่านการตรวจสอบความเท่าเทียมด้านรันไทม์/การสอบถาม/โครงสร้าง โดยมีอัตราการขยายตัวของโทเคนรวมตามแบบจำลอง ~1,293.6× และอัตราการขยายตัวของต้นทุนตามแบบจำลอง ~600.3× (การคาดการณ์จากตัวประเมินภายใน ไม่ใช่ค่าใช้จ่าย LLM ที่เรียกเก็บจริง) เรียกดูซ้ำได้ด้วยคำสั่ง: `npx bla-agents benchmark`

| ไฟล์เป้าหมาย | ข้อมูลที่เปิดเผย ก่อน → หลัง | จำนวนโหนดภาระผูกพัน ก่อน → หลัง | โทเคนตามแบบจำลอง ก่อน → หลัง | ตัวคูณโทเคน | ความเท่าเทียมรันไทม์ |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. การคำนวณ Sound-Pan ของ DX-Ball** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ ผ่าน |
| **2. สะพาน Clipboard Electron ของ Notion (.asar)** (`electron-asar`) | 98 → 2 | 9 → 1310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ ผ่าน |
| **3. ตัวตรวจสอบใบอนุญาตและการเข้ารหัสระดับองค์กร** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ ผ่าน |
| **4. เคอร์เนลเข้ารหัส WebAssembly (.wasm)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ ผ่าน |
| **5. ไบนารี Native ELF64 Rust/Go/Electron/Dart** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ ผ่าน |
| **6. ฐานข้อมูลสิทธิ์ SQLite ในเครื่อง (.sqlite)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ ผ่าน |
| **7. โมเดล AI Edge ส่วนบุคคล (.safetensors)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ ผ่าน |
| **8. ไบต์โค้ด Android Dalvik (classes.dex)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ ผ่าน |
| **9. PropertyList ของแอป Apple (Info.plist)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ ผ่าน |
| **10. แอสเซมบลี .NET Managed CLR (.dll)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ ผ่าน |
| **11. โมดูล Erlang/OTP BEAM (.beam)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ ผ่าน |
| **12. ไบต์โค้ดสัญญา EVM (เมทาดาทา Solidity)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ ผ่าน |
| **13. ไฟล์บันทึกแพ็กเก็ตเครือข่าย libpcap (.pcap)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ ผ่าน |
| **14. โมดูลข้อความ NVIDIA PTX (.ptx)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ ผ่าน |
| **15. ตารางสตริงสิทธิ์ JavaScript (.js)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ ผ่าน |
| **16. เมทาดาทาโมเดล GGUF (.gguf)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ ผ่าน |

### ต้นทุนทางวิศวกรรม (วัดผลจริง)

บนชุดทดสอบ JS 21 โมดูล (ซอร์สโค้ด 61,142 B) การทดสอบแบบ A/B สลับกัน (PR #344) ช่วยลดเวลาบิลด์เฉลี่ย p50 (wall time) ลง 36.3% ที่ระดับ bankrupt (2,169.73 → 1,381.48 ms) และลดลง 35.9% ที่ระดับ balanced (981.79 → 628.92 ms) โดยได้ไฟล์ผลลัพธ์การบิลด์เหมือนเดิมทุกไบต์ เวลาเริ่มต้นและรันโปรเซสที่วัดได้คือ 52.5 ms สำหรับไฟล์เดิม เทียบกับ 64.6 ms ที่ระดับ balanced (อัตราส่วนแบบจับคู่ 1.16×) และ 63.9 ms ที่ระดับ bankrupt (1.32×) — คิดเป็นต้นทุน preamble ครั้งเดียวประมาณ 11–12 ms ต่อโปรเซส CLI อายุสั้น ขนาดไฟล์ผลลัพธ์การบิลด์ที่สร้างใหม่คือ 5,000,060 B (81.8×) CI รันชุดทดสอบ 249 ไฟล์ (1,725+ เทสต์) บน Ubuntu (Node 22.23.4 & 24), macOS (Node 24) และ Windows (Node 24) เรียกดูตัวเลขการบิลด์ซ้ำได้ด้วยคำสั่ง: `node scripts/bench-harden.mjs --intensity=bankrupt --runs=5`

### การประเมิน Red-Blue ด้วยเอเจนต์กล่องดำและผลทดสอบเอเจนต์จริง

ในการประเมินสองรอบ (PR #345) เอเจนต์ red-team แบบกล่องดำที่เป็นอิสระ 4 ตัวได้โจมตีเป้าหมายภายในที่ผ่านการปรับปรุงแล้ว 3 รายการ (Node CJS, ESM+WASM, Python) รอบที่ 1 สามารถดึงความลับได้ทั้งหมดและถอดโล่ป้องกันออกได้ 97.6%–99.98% หลังจากแก้ไขจุดอ่อน รอบที่ 2 (ด้วย seed ใหม่) สามารถบล็อกการโจมตีได้ดังนี้:

- การกำหนดค่า seed ไบต์ต่ำ / การพลิกบิตสูง (8..31) ใน JS: ดึงความลับสำเร็จ 0/24 ครั้ง (ได้เพียงข้อมูลขยะหรือ URL หลอก)
- แฟล็กดีบัก/โหลดล่วงหน้า (`--inspect`, `--import`, `--require`, `-r`, `NODE_OPTIONS`): หยุดทำงานอย่างปลอดภัย (fail-closed, exit 1)
- ฟังก์ชันดัก `fs` Proxy จาก ESM wrapper ภายนอก: ถูกตรวจจับด้วย `util.types.isProxy` แบบเนทีฟ
- การค้นหาความลับแบบ plaintext ใน Python และการถอด self-seal/warm-up: ไม่มีความลับแบบ plaintext หลงเหลือ; การลบหรือ stub self-seal/warm-up จะถูกบล็อก (fail-closed)
- การถอด custom section ของ WASM ตามคำนำหน้า `bla.*`/`enclave.*`: ชื่อเซกชันทั่วไปที่สร้างจาก seed; การลบเซกชันจะทำให้ค่าแฮชของ sidecar ไม่ตรง
- การแก้ไขไฟล์เดี่ยวหรือไฟล์คู่ (sibling) อย่างง่าย: ถูกบล็อก (fail-closed) เนื่องจากค่าแฮช SHA-256 ไม่ตรง

ขีดจำกัดแบบ white-box: ผู้โจมตีที่เป็นระบบซึ่งสามารถ constant-fold runtime seed ที่ยังสมบูรณ์ได้ทั้งหมด คำนวณตราประทับ SHA-256 แบบ in-band ที่ไม่ได้ใช้คีย์ใหม่ หรือดัก `Module.prototype._compile` ในหน่วยความจำ (`node -e`) ยังคงสามารถถอดเลเยอร์ฝั่งไคลเอนต์ออกได้ (~99% ของไบต์ที่แทรก) ควรเก็บคีย์ลับสำหรับเซ็นและความลับสำคัญสูงสุดไว้บนเซิร์ฟเวอร์ ในการศึกษา shell-agent อย่างอิสระบน BLA v3.6.0 (issue #319, 3 รอบต่อเป้าหมาย) โทเคนอินพุตมัธยฐานเพิ่มขึ้น 1.86×–3.58× บน 4 เป้าหมายที่ผ่านเกณฑ์คะแนนค่าเริ่มต้น (1.18× บน SQLite) และการสร้างโค้ดขึ้นใหม่จากไฟล์ที่ปรับปรุงแล้วทั้ง 15 ครั้งผ่านการตรวจสอบการทำงาน 12/12 รายการ

รายละเอียดเต็ม: [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [รายงานการทดสอบ REA เชิงประจักษ์](../redteam/empirical-rea-validation.md)

<a id="faq"></a>

## คำถามที่พบบ่อย (FAQ)

<details>
<summary><strong>เอเจนต์ AI ใดบ้างที่สามารถใช้ BLA ได้?</strong></summary>

เอเจนต์ใดก็ตามที่รองรับ MCP server ในเครื่องหรือเวิร์กโฟลว์ `SKILL.md` (Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Google Antigravity, OpenCode, VS Code และ GitHub Copilot CLI) รันคำสั่ง `npx bla-agents setup` เพื่อตั้งค่า

</details>

<details>
<summary><strong>BLA ทำให้แอปช้าลงหรือเปลี่ยนผลลัพธ์ตอนรันไทม์หรือไม่?</strong></summary>

ไม่ ลูปการทำงานหลักของธุรกิจไม่ได้รับผลกระทบ: ตัวตัดงบประมาณอยู่หลัง opaque predicate ทางทฤษฎีจำนวนเชิง $O(1)$ ($7x^2 - 1 \neq y^2 \pmod 7$) และเมทาดาทาที่ไม่ทำงาน ขณะที่เป้าหมายเบนช์มาร์กทั้ง 16 รายการคงความเท่าเทียมของอินพุต/เอาต์พุตไว้ 100% สำหรับโปรเซส CLI อายุสั้นจะมีต้นทุนการเริ่มต้น/แปลผล preamble เพียงครั้งเดียว (วัดได้อัตราส่วนการเริ่มต้นโปรเซส 1.16×–1.32× บนชุดทดสอบ JS 21 โมดูล)

</details>

<details>
<summary><strong>ฉันต้องติดตั้ง Hopper, Ghidra, IDA หรือ WABT ไว้ก่อนหรือไม่?</strong></summary>

ไม่ โล่ป้องกันทั้ง 26 ฟอร์แมตถูกสร้างไว้ใน `bla-agents` โดยตรงและไม่มีการพึ่งพาภายนอกเลย

</details>

<details>
<summary><strong>BLA อัปโหลดซอร์สโค้ดหรือไฟล์ไบนารีของฉันไปที่ใดหรือไม่?</strong></summary>

ไม่เคย การทำงานทั้งหมดรันบนเครื่องของคุณ 100%

</details>

<a id="documentation"></a>

## เอกสารประกอบ

- [การติดตั้งและตั้งค่าเอเจนต์](../installation.md)
- [แคตตาล็อก CLI และเครื่องมือ MCP 31 รายการ](../cli-and-mcp.md)
- [เมทริกซ์การป้องกันทางเทคนิค Counter-REA](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [รายงานการทดสอบ REA เชิงประจักษ์และ Red-Blue](../redteam/empirical-rea-validation.md)
- [ข้อจำกัดความรับผิด](../../DISCLAIMER.md) · [ใบอนุญาต MIT](../../LICENSE)

## ประวัติดาว

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) วาดการเติบโตของดาว GitHub ของ [`qybaihe/bla`](https://github.com/qybaihe/bla) รูปถูกแคชประมาณหนึ่งวัน ไม่ใช่ตัวนับรายวินาที คลิกรูปเพื่อเปิดประวัติทั้งหมด

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="กราฟประวัติดาวของคลัง qybaihe/bla" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
