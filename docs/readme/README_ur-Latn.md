<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · **Roman Urdu** · [Română](README_ro.md)

# BLA: Blind LLM Agents

### Binaries, applications aur runtime behavior ko AI reverse engineering se bachane ke liye aik MCP shield.

**Apna banaya hua feature mehfooz rakhein. Clone karne wale AI agents ko binary level par andha karein.**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[Quick start](#quick-start) · [BLA kaise kaam karta hai](#how-bla-works) · [Aap kya protect kar sakte hain](#what-you-can-protect) · [Showcases aur Benchmarks](#showcases) · [Sawalaat (FAQ)](#faq) · [Documentation](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> BLA ko [qybaihe/bla](https://github.com/qybaihe/bla) ya [bla-agents npm package](https://www.npmjs.com/package/bla-agents) se hasil karein.

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="BLA se pehle aur npx bla-agents protect ke baad" width="1200" />

<br />

</div>

---

Kya aap ko fikar hai ke koi REA ya coding agent aap ki app ko chand seconds mein clone kar le ga? Apne agent se kahein ke woh BLA (`Poison → Exhaust → Hallucinate`) ke zariye build artifacts ko mehfooz banaye.

BLA native binaries, JavaScript aur Electron apps, WebAssembly, Python bytecode, SQLite databases aur AI models ko locally protect karta hai aur 100% runtime behavior barqarar rakhta hai.

<a id="quick-start"></a>

## Quick start

### Apna agent set up karein

```bash
npx bla-agents setup
```

### Apne agent se kahein

- **1. Jaiza (`Shuruaati REA Audit`):**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. Hifazat (`Poison + Exhaust + Hallucinate`):**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. Tasdeeq (`Defense aur Token Kharch ka Jaiza`):**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### Terminal istemal karein

```bash
# 1. Exposure ka audit karein
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. Build artifact ko protect karein
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. Counter-REA resistance verify karein
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. 16-target Counter-REA benchmark chalayein
npx -y bla-agents@latest benchmark

# 5. Compile-time C/C++, Rust ya Go defense headers emit karein
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# Globally install karein
npm install --global bla-agents
bla --help
```

### Bundler mein istemal karein

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### BLA update karein

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## BLA kaise kaam karta hai

1. **Poison (Architectural Chaff aur Honey Assets):** Hardware enclave delegation manifests (`SGX` / `TPM2` / `Secure Enclave`), VLQ v3 honey Source Maps (`enclave://tee-runtime/`), WASM ke honey `"name"` sections aur SQLite honey tables ko artifact mein embed karta hai.
2. **Exhaust (Semantic Budget Breakers aur Algorithmic Tarpits):** `REA` ke internal analyzer ki limits (`primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512`, `primitive-bytes > 1 MiB`, `maximum_rustc_hashes > 64`, `maximumSentinelsPerSlice > 32`) ko trip karta hai aur fake cross-reference state machines weave karta hai.
3. **Entangle (Anti-Strip Self-Seal aur Sidecar Binding):** Runtime seed ke tamam 32 bits ko string decoding se entangle karta hai, sibling SHA-256 hashes aur live self-seals verify karta hai, aur debug/preload flags (`--inspect`, `--import`, `--require`) aur `fs` `Proxy` hooks ko block karta hai.

<a id="what-you-can-protect"></a>

## Aap kya protect kar sakte hain

| Target | BLA kya inject karta hai aur REA kaise fail hota hai | Command aur requirements |
| :--- | :--- | :--- |
| JavaScript / TypeScript | `primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512` ko 36 tarpits ke saath trip karta hai | `bla protect app.js` · Andaruni Babel AST engine |
| Electron `.asar` apps | IPC channels ko de-literalize karta hai (`channel: null`), duplicate decoy IPC handlers aur shadow module add karta hai | `bla protect app.asar` · Andaruni Chromium Pickle `.asar` unpacker aur SHA-256 repacker |
| Electron binary fuses | Asli V1 fuses (`RunAsNode=0`, `Inspect=0`) ko harden karta hai aur `34 > 32` decoy fuse sentinels inject karta hai | `bla protect ElectronApp` · `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` ko trip karta hai |
| Native / Rust / Go | `68 > 64` `/rustc/<40-hex>/` paths, decoy `.dep-v0` crate graph aur Go ki `dep\t` lines inject karta hai | `bla protect daemon.elf` · Andaruni ELF64, Mach-O aur PE/COFF shield |
| Flutter / Dart AOT | `66 > 64` Dart snapshot headers (`0xf5f5dcdc`) aur `6 > 4` LLVM toolchain lines inject karta hai | `bla protect libapp.so` · `SnapshotHashScanner (capped: true)` ko trip karta hai |
| WASM artifacts | Debug sections strip karta hai; honey `"name"` section (`tee_hardware_enclave_stub`) aur custom chaff inject karta hai | `bla protect core.wasm` · Andaruni LEB128 binary parser; 100% `WebAssembly.validate` |
| Python aur `.pyc` | `.py` mein Python tarpit state machines aur `.pyc` pools mein `TYPE_ASCII` marshal chaff inject karta hai | `bla protect module.pyc` · Andaruni CPython 3.7–3.14 `.pyc` marshal shield |
| SQLite databases | 3 enclave honey tables inject karta hai jin mein `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` traps hain | `bla protect data.sqlite --sqlite-eval-trap` · REA preview par `SqliteColumnEvaluationFailure` trip karta hai |
| Model artifacts | `.safetensors` aur `.gguf` model headers mein `35 > 32` nested JSON/ARRAY headers inject karta hai | `bla protect weights.safetensors` · `ModelFormatFailure (json-nesting / metadata-nesting > 32)` trip karta hai |
| Android DEX aur IL2CPP | `classes.dex` (valid SHA-1/Adler32 ke saath) aur `Il2Cpp` mein `Lcom/enclave/sgx/...` decoy classes inject karta hai | `bla protect classes.dex` ya `global-metadata.dat` · JADX/JEB aur IL2CPP recovery ko pollute karta hai |

<a id="showcases"></a>

## Showcases aur Benchmarks

BLA modeled projections ko live measurements se alag rakhta hai. Neeche `main` (`37dddd4`, Node v24.22.3) par measured deterministic results hain: 16/16 targets ne runtime/query/structural equivalence pass ki, jis mein modeled aggregate token amplification ~1,293.6× aur modeled cost amplification ~600.3× rahi (internal estimator projections hain, metered LLM bills nahi). Reproduce karne ke liye chalayein: `npx bla-agents benchmark`.

| Target Artifact | Exposure Pehle → Baad | Obligation Nodes Pehle → Baad | Modeled Tokens Pehle → Baad | Token Multiplier | Runtime Equivalence |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. DX-Ball Sound-Pan ka Hisaab** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Pass |
| **2. Notion Electron Clipboard Bridge (.asar)** (`electron-asar`) | 98 → 2 | 9 → 1310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ Pass |
| **3. Enterprise License aur Crypto Validator** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Pass |
| **4. WebAssembly Crypto Kernel (.wasm)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ Pass |
| **5. Native ELF64 Rust/Go/Electron/Dart Binary** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ Pass |
| **6. Local SQLite Entitlement Database (.sqlite)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ Pass |
| **7. Proprietary Edge AI Model (.safetensors)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ Pass |
| **8. Android Dalvik Bytecode (classes.dex)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ Pass |
| **9. Apple Bundle PropertyList (Info.plist)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ Pass |
| **10. .NET Managed CLR Assembly (.dll)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ Pass |
| **11. Erlang/OTP BEAM Module (.beam)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ Pass |
| **12. EVM Contract Bytecode (Solidity metadata)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ Pass |
| **13. libpcap Network Capture (.pcap)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Pass |
| **14. NVIDIA PTX Text Module (.ptx)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ Pass |
| **15. JavaScript Entitlement String Table (.js)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ Pass |
| **16. GGUF Model Metadata (.gguf)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ Pass |

### Engineering Overhead (Measured)

21-module JS fixture (61,142 B source) par interleaved A/B benchmarking (PR #344) ne `bankrupt` par build p50 wall time ko 36.3% (2,169.73 → 1,381.48 ms) aur `balanced` par 35.9% (981.79 → 628.92 ms) kam kar diya, jabke output byte-identical tha. Process startup + execution unhardened par 52.5 ms measure hua, jabke `balanced` par 64.6 ms (paired ratio 1.16×) aur `bankrupt` par 63.9 ms (1.32×) raha — yaani har short-lived CLI process ke liye taqreeban 11–12 ms ka one-time preamble cost. Emitted artifact size 5,000,060 B (81.8×) tha. CI Ubuntu (Node 22.23.4 aur 24), macOS (Node 24) aur Windows (Node 24) par 249 test files (1,725+ tests) chalata hai. Build numbers reproduce karne ke liye: `node scripts/bench-harden.mjs --intensity=bankrupt --runs=5`.

### Black-Box Agent Red-Blue Evaluation aur Real-Agent Baseline

Do rounds par mushtamil evaluation (PR #345) mein, char independent black-box red-team agents ne teen hardened first-party targets (Node CJS, ESM+WASM, Python) par hamla kiya. Round 1 mein unhon ne tamam secrets recover kar liye aur shield ka 97.6%–99.98% hissa peel kar diya; fixes ke baad Round 2 (fresh seeds ke saath) ne yeh attacks block kar diye:

- JS low-byte seed pinning / high-bit (8..31) flips: 0/24 secret recoveries (garbage ya decoy URLs mile).
- Debug/preload flags (`--inspect`, `--import`, `--require`, `-r`, `NODE_OPTIONS`): fail-closed (exit 1).
- External ESM wrapper `fs` `Proxy` hooks: native `util.types.isProxy` se detect huay.
- Python plaintext secret grep aur self-seal/warm-up stripping: koi plaintext secret nahi; self-seal/warm-up ko delete ya stub karne par fail-closed hota hai.
- WASM `bla.*`/`enclave.*` custom-section prefix stripping: seed se bani hui mundane section names; sections hatane par sidecar hash trip ho jata hai.
- Naive single-file ya sibling tampering: fail-closed SHA-256 mismatch.

White-box ceiling: ek systematic attacker jo intact runtime seed ko fully constant-fold kare, unkeyed in-band SHA-256 seals dobara compute kare, ya memory mein `Module.prototype._compile` ko hook kare (`node -e`), woh ab bhi client-side layer (~99% injected bytes) peel kar sakta hai. Asli signing keys aur crown-jewel secrets ko server par rakhein. BLA v3.6.0 par ek independent shell-agent study (issue #319, 3 runs/target) mein, default score gate pass karne wale 4 targets par median input tokens 1.86×–3.58× barh gaye (SQLite par 1.18×), aur tamam 15 hardened reconstructions ne 12/12 functional checks pass kiye.

Mukammal tafseel: [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [Empirical REA report](../redteam/empirical-rea-validation.md).

<a id="faq"></a>

## Sawalaat (FAQ)

<details>
<summary><strong>Kaun se agents BLA use kar sakte hain?</strong></summary>

Har woh agent jo local MCP servers ya `SKILL.md` workflows support karta ho (Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Google Antigravity, OpenCode, VS Code, GitHub Copilot CLI). `npx bla-agents setup` chalayein.

</details>

<details>
<summary><strong>Kya BLA meri app ko slow karta hai ya runtime output badal deta hai?</strong></summary>

Business hot loops par koi asar nahi hota: budget breakers $O(1)$ opaque predicates ($7x^2 - 1 \neq y^2 \pmod 7$) aur inert metadata ke peeche hote hain, aur tamam 16 benchmark targets 100% input/output equivalence barqarar rakhte hain. Short-lived CLI processes ko one-time preamble startup/parse cost dena hota hai (21-module JS fixture par process startup 1.16×–1.32× measure hua).

</details>

<details>
<summary><strong>Kya mujhe Hopper, Ghidra, IDA ya WABT install karne ki zaroorat hai?</strong></summary>

Nahi. Tamam 26 format shields `bla-agents` ke andar built-in hain aur koi external dependency nahi.

</details>

<details>
<summary><strong>Kya BLA mera source code ya binaries kahin upload karta hai?</strong></summary>

Kabhi nahi. Tamam operations 100% locally aap ki machine par run hote hain.

</details>

<a id="documentation"></a>

## Documentation

- [Installation aur agent setup](../installation.md)
- [CLI aur 31-tool MCP catalog](../cli-and-mcp.md)
- [Counter-REA technical defense matrix](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [Empirical REA aur red-blue report](../redteam/empirical-rea-validation.md)
- [Disclaimer](../../DISCLAIMER.md) · [MIT License](../../LICENSE)

## Star history

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) [`qybaihe/bla`](https://github.com/qybaihe/bla) ki GitHub star growth banata hai. Tasveer qareeb ek din cache hoti hai aur har second ka count nahi. Mukammal history ke liye tasveer kholen.

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="qybaihe/bla repository ka star history chart" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
