<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · **മലയാളം** · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### AI റിവേഴ്സ് എഞ്ചിനീയറിംഗിൽ നിന്ന് ബൈനറികളെയും ആപ്ലിക്കേഷനുകളെയും സംരക്ഷിക്കുന്നതിനുള്ള ഏക MCP ഷീൽഡ്.

**നിങ്ങൾ നിർമ്മിച്ച ഫീച്ചർ സുരക്ഷിതമാക്കുക. അത് പകർത്താൻ ശ്രമിക്കുന്ന AI ഏജന്റുകളെ ബൈനറി തലത്തിൽ തടയുക.**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[വേഗത്തിൽ തുടങ്ങാം](#quick-start) · [BLA എങ്ങനെ പ്രവർത്തിക്കുന്നു](#how-bla-works) · [എന്തൊക്കെ സംരക്ഷിക്കാം](#what-you-can-protect) · [ഷോകേസുകളും ബെഞ്ച്മാർക്കുകളും](#showcases) · [പതിവ് ചോദ്യങ്ങൾ (FAQ)](#faq) · [ഡോക്യുമെന്റേഷൻ](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> BLA [qybaihe/bla](https://github.com/qybaihe/bla) അല്ലെങ്കിൽ [bla-agents npm പാക്കേജ്](https://www.npmjs.com/package/bla-agents) എന്നിവയിൽ നിന്ന് ലഭ്യമാക്കാം.

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="BLA-ക്ക് മുമ്പും npx bla-agents protect-ക്ക് ശേഷവും" width="1200" />

<br />

</div>

---

REA ഉപയോഗിച്ച് നിങ്ങളുടെ ആപ്പ് നിമിഷങ്ങൾക്കുള്ളിൽ ക്ലോൺ ചെയ്യപ്പെടുമെന്ന് ആശങ്കയുണ്ടോ? BLA (`Poison → Exhaust → Hallucinate`) ഉപയോഗിച്ച് ബിൽഡ് ആർട്ടിഫാക്കറ്റുകൾ സുരക്ഷിതമാക്കാൻ നിങ്ങളുടെ ഏജന്റിനോട് ആവശ്യപ്പെടുക.

നേറ്റീവ് ബൈനറികൾ, JavaScript/Electron ആപ്പുകൾ, WebAssembly, Python ബൈറ്റ്കോഡ്, SQLite ഡാറ്റാബേസുകൾ, AI മോഡലുകൾ എന്നിവ 100% റൺടൈം കൃത്യതയോടെ പ്രാദേശികമായി സംരക്ഷിക്കാൻ BLA സഹായിക്കുന്നു.

<a id="quick-start"></a>

## വേഗത്തിൽ തുടങ്ങാം

### ഏജന്റ് സജ്ജമാക്കുക

```bash
npx bla-agents setup
```

### ഏജന്റിനോട് ആവശ്യപ്പെടുക

- **1. ഓഡിറ്റ് (`പ്രാഥമിക REA ഓഡിറ്റ്`):**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. സംരക്ഷണം (`Poison + Exhaust + Hallucinate`):**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. സ്ഥിരീകരണം (`ഡിഫൻസ്ും ടോക്കൺ ചെലവും`):**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### ടെർമിനൽ ഉപയോഗിക്കുക

```bash
# 1. എക്സ്പോഷർ ഓഡിറ്റ് ചെയ്യുക
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. ബിൽഡ് ആർട്ടിഫാക്കറ്റ് സംരക്ഷിക്കുക
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. Counter-REA പ്രതിരോധം സ്ഥിരീകരിക്കുക
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. 16-ടാർഗെറ്റ് Counter-REA ബെഞ്ച്മാർക്ക് റൺ ചെയ്യുക
npx -y bla-agents@latest benchmark

# 5. കംപൈൽ-ടൈം C/C++, Rust, Go ഡിഫൻസ് ഹെഡറുകൾ പുറപ്പെടുവിക്കുക
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# ഗ്ലോബലായി ഇൻസ്റ്റാൾ ചെയ്യുക
npm install --global bla-agents
bla --help
```

### ബണ്ട്ലറിൽ ഉപയോഗിക്കുക

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### BLA അപ്ഡേറ്റ് ചെയ്യുക

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## BLA എങ്ങനെ പ്രവർത്തിക്കുന്നു

1. **Poison (ആർക്കിടെക്ചറൽ ചാഫും ഹണി റിസോഴ്‌സുകളും):** ഹാർഡ്വെയർ എൻക്ലേവ് ഡെലഗേഷൻ മാനിഫെസ്റ്റുകൾ (`SGX` / `TPM2` / `Secure Enclave`), VLQ v3 ഹണി സോഴ്സ് മാപ്പുകൾ (`enclave://tee-runtime/`), WASM ഹണി `"name"` സെക്ഷനുകൾ, ഹണി SQLite ടേബിളുകൾ എന്നിവ എംബെഡ് ചെയ്യുന്നു.
2. **Exhaust (സിമാന്റിക് ബജറ്റ് ബ്രേക്കറുകളും അൽഗോരിതമിക് താർപിറ്റുകളും):** `REA`-യുടെ ആന്തരിക അനലൈസർ പരിധികൾ (`primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512`, `primitive-bytes > 1 MiB`, `maximum_rustc_hashes > 64`, `maximumSentinelsPerSlice > 32`) പ്രവർത്തനക്ഷമമാക്കുകയും കൃത്രിമ ക്രോസ്-റഫറൻസ് സ്റ്റേറ്റ് മെഷീനുകൾ നെയ്തെടുക്കുകയും ചെയ്യുന്നു.
3. **Entangle (ആന്റി-സ്ട്രിപ്പ് സെൽഫ്-സീലും സൈഡ്കാർ ബൈന്റിംഗും):** റൺടൈം സീഡിന്റെ മുഴുവൻ 32 ബിറ്റുകളും സ്ട്രിംഗ് ഡീകോഡിംഗുമായി ബന്ധിപ്പിക്കുന്നു, സിബ്ലിംഗ് SHA-256 ഹാഷുകളും ലൈവ് സെൽഫ്-സീലുകളും പരിശോധിക്കുന്നു, ഡീബഗ്/പ്രീലോഡ് ഫ്ലാഗുകൾ (`--inspect`, `--import`, `--require`) এবং `fs` `Proxy` ഹൂക്കുകൾ തടയുന്നു.

<a id="what-you-can-protect"></a>

## എന്തൊക്കെ സംരക്ഷിക്കാം

| ടാർഗെറ്റ് | BLA എന്ത് ഇൻജക്റ്റ് ചെയ്യുന്നു, REA എങ്ങനെ പരാജയപ്പെടുന്നു | കമാൻഡും ആവശ്യകതകളും |
| :--- | :--- | :--- |
| JavaScript / TypeScript | `primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512` എന്നിവ 36 താർപിറ്റുകളോടൊപ്പം ട്രിപ്പ് ചെയ്യുന്നു | `bla protect app.js` · ബിൽറ്റ്-ഇൻ Babel AST എഞ്ചിൻ |
| Electron `.asar` ആപ്പുകൾ | IPC ചാനലുകൾ ഡി-ലിറ്ററലൈസ് ചെയ്യുന്നു (`channel: null`), തുല്യ decoy IPC ഹാൻഡ്ലറുകളും shadow മോഡ്യൂളും ചേർക്കുന്നു | `bla protect app.asar` · ബിൽറ്റ്-ഇൻ Chromium Pickle `.asar` അൺപാക്കറും SHA-256 റീപാക്കറും |
| Electron ബൈനറി ഫ്യൂസുകൾ | യഥാർത്ഥ V1 ഫ്യൂസുകൾ (`RunAsNode=0`, `Inspect=0`) ശക്തിപ്പെടുത്തുകയും `34 > 32` decoy ഫ്യൂസ് സെന്റിനലുകൾ ഇൻജക്റ്റ് ചെയ്യുകയും ചെയ്യുന്നു | `bla protect ElectronApp` · `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` ട്രിപ്പ് ചെയ്യുന്നു |
| Native / Rust / Go | `68 > 64` `/rustc/<40-hex>/` പാത്തുകൾ, decoy `.dep-v0` crate ഗ്രാഫ്, Go `dep\t` ലൈനുകൾ എന്നിവ ഇൻജക്റ്റ് ചെയ്യുന്നു | `bla protect daemon.elf` · ബിൽറ്റ്-ഇൻ ELF64, Mach-O, PE/COFF ഷീൽഡ് |
| Flutter / Dart AOT | `66 > 64` Dart സ്നാപ്ഷോട്ട് ഹെഡറുകൾ (`0xf5f5dcdc`) + `6 > 4` LLVM ടൂൾചെയിൻ ലൈനുകൾ ഇൻജക്റ്റ് ചെയ്യുന്നു | `bla protect libapp.so` · `SnapshotHashScanner (capped: true)` ട്രിപ്പ് ചെയ്യുന്നു |
| WASM ആർട്ടിഫാക്കറ്റുകൾ | ഡീബഗ് സെക്ഷനുകൾ സ്ട്രിപ്പ് ചെയ്യുന്നു; ഹണി `"name"` സെക്ഷൻ (`tee_hardware_enclave_stub`) + കസ്റ്റം ചാഫ് ഇൻജക്റ്റ് ചെയ്യുന്നു | `bla protect core.wasm` · ബിൽറ്റ്-ഇൻ LEB128 ബൈനറി പാർസർ; 100% `WebAssembly.validate` |
| Python & `.pyc` | `.py`-യിൽ Python താർപിറ്റ് സ്റ്റേറ്റ് മെഷീനുകളും `.pyc` പൂളുകളിൽ `TYPE_ASCII` marshal ചാഫും ഇൻജക്റ്റ് ചെയ്യുന്നു | `bla protect module.pyc` · ബിൽറ്റ്-ഇൻ CPython 3.7–3.14 `.pyc` marshal ഷീൽഡ് |
| SQLite ഡാറ്റാബേസുകൾ | `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` traps ഉള്ള 3 enclave honey ടേബിളുകൾ ഇൻജക്റ്റ് ചെയ്യുന്നു | `bla protect data.sqlite --sqlite-eval-trap` · REA പ്രിവ്യൂവിൽ `SqliteColumnEvaluationFailure` ട്രിപ്പ് ചെയ്യുന്നു |
| മോഡൽ ആർട്ടിഫാക്കറ്റുകൾ | `.safetensors`, `.gguf` മോഡൽ ഹെഡറുകളിൽ `35 > 32` nested JSON/ARRAY ഹെഡറുകൾ ഇൻജക്റ്റ് ചെയ്യുന്നു | `bla protect weights.safetensors` · `ModelFormatFailure (json-nesting / metadata-nesting > 32)` ട്രിപ്പ് ചെയ്യുന്നു |
| Android DEX & IL2CPP | `classes.dex` (valid SHA-1/Adler32) & `Il2Cpp`-ൽ `Lcom/enclave/sgx/...` decoy ക്ലാസുകൾ ഇൻജക്റ്റ് ചെയ്യുന്നു | `bla protect classes.dex` അല്ലെങ്കിൽ `global-metadata.dat` · JADX/JEB & IL2CPP പുനർനിർമ്മാണത്തെ മലിനമാക്കുന്നു |

<a id="showcases"></a>

## ഷോകേസുകളും ബെഞ്ച്മാർക്കുകളും

BLA മോഡൽ പ്രൊജക്ഷനുകളെയും ലൈവ് അളവുകളെയും പ്രത്യേകം കണക്കിലെടുക്കുന്നു. `main` (`37dddd4`, Node v24.22.3)-ൽ അളന്ന നിശ്ചിത ഫലങ്ങളാണ് താഴെ കൊടുത്തിരിക്കുന്നത്: 16/16 ടാർഗെറ്റുകൾ റൺടൈം/ക്വേരി/ഘടനാപരമായ തുല്യത പാസ്കരിച്ചു, മോഡൽ ഏകീകൃത ടോക്കൺ ആംപ്ലിഫിക്കേഷൻ ~1,293.6×, മോഡൽ ചെലവ് ആംപ്ലിഫിക്കേഷൻ ~600.3× (ആന്തരിക എസ്റ്റിമേറ്റർ പ്രൊജക്ഷനുകൾ, മീറ്റർ ചെയ്ത LLM ബില്ലുകൾ അല്ല). പുനരാവിഷ്കരിക്കാൻ: `npx bla-agents benchmark`.

| ടാർഗെറ്റ് ആർട്ടിഫാക്കറ്റ് | എക്സ്പോഷർ മുമ്പ് → ശേഷം | ഒബ്ലിഗേഷൻ നോഡുകൾ മുമ്പ് → ശേഷം | മോഡൽ ടോക്കണുകൾ മുമ്പ് → ശേഷം | ടോക്കൺ മൾട്ടിപ്ലയർ | റൺടൈം തുല്യത |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. DX-Ball Sound-Pan കണക്കുകൂട്ടൽ** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ പാസ് |
| **2. Notion Electron ക്ലിപ്ബോർഡ് ബ്രിഡ്ജ് (.asar)** (`electron-asar`) | 98 → 2 | 9 → 1310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ പാസ് |
| **3. എൻ്റർപ്രൈസ് ലൈസൻസ് & ക്രിപ്റ്റോ വാലിഡേറ്റർ** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ പാസ് |
| **4. WebAssembly ക്രിപ്റ്റോ കെർണൽ (.wasm)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ പാസ് |
| **5. Native ELF64 Rust/Go/Electron/Dart ബൈനറി** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ പാസ് |
| **6. പ്രാദേശിക SQLite എൻ്റൈറ്റിൽമെൻ്റ് ഡാറ്റാബേസ് (.sqlite)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ പാസ് |
| **7. പ്രോപ്രൈറ്ററി എഡ്ജ് AI മോഡൽ (.safetensors)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ പാസ് |
| **8. Android Dalvik ബൈറ്റ്കോഡ് (classes.dex)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ പാസ് |
| **9. Apple ബണ്ടിൽ PropertyList (Info.plist)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ പാസ് |
| **10. .NET മാനേജ്ഡ് CLR അസംബ്ലി (.dll)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ പാസ് |
| **11. Erlang/OTP BEAM മോഡ്യൂൾ (.beam)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ പാസ് |
| **12. EVM കോൺട്രാക്റ്റ് ബൈറ്റ്കോഡ് (Solidity മെറ്റാഡാറ്റ)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ പാസ് |
| **13. libpcap നെറ്റ്വർക്ക് ക്യാപ്ചർ (.pcap)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ പാസ് |
| **14. NVIDIA PTX ടെക്സ്റ്റ് മോഡ്യൂൾ (.ptx)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ പാസ് |
| **15. JavaScript എൻ്റൈറ്റിൽമെൻ്റ് സ്ട്രിംഗ് ടേബിൾ (.js)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ പാസ് |
| **16. GGUF മോഡൽ മെറ്റാഡാറ്റ (.gguf)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ പാസ് |

### എഞ്ചിനീയറിംഗ് ഓവർഹെഡ് (അളന്നത്)

21-മോഡ്യൂൾ JS ഫിക്കസ്റ്ററിൽ (61,142 B സോഴ്സ്), ഇന്റർലീവ്ഡ് A/B ബെഞ്ച്മാർക്കിംഗ് (PR #344) `bankrupt`-ൽ ബിൽഡ് p50 വാൾ ടൈം 36.3% (2,169.73 → 1,381.48 ms) കുറച്ചു, `balanced`-ൽ 35.9% (981.79 → 628.92 ms) കുറച്ചു; ഔട്ട്പുട്ട് ബൈറ്റ്-തോറും തികച്ചും ഒരേ പോലെയായിരുന്നു. പ്രോസസ് സ്റ്റാർട്ടപ്പ് + എക്സിക്യൂഷൻ അൺഹാർഡൻഡ് 52.5 ms-നെതിരെ `balanced`-ൽ 64.6 ms (പെയേഡ് അനുപാതം 1.16×), `bankrupt`-ൽ 63.9 ms (1.32×) ആയി അളന്നു — ഓരോ short-lived CLI പ്രോസസ്സിനും ഏകദേശം 11–12 ms ഒരു തവണ മാത്രം preamble ചെലവ്. പുറപ്പെടുവിച്ച ആർട്ടിഫാക്കറ്റ് വലുപ്പം 5,000,060 B (81.8×) ആയിരുന്നു. CI Ubuntu (Node 22.23.4 & 24), macOS (Node 24), Windows (Node 24) എന്നിവയിൽ 249 ടെസ്റ്റ് ഫൈലുകൾ (1,725+ ടെസ്റ്റുകൾ) റൺ ചെയ്യുന്നു. ബിൽഡ് കണക്കുകൾ പുനരാവിഷ്കരിക്കാൻ: `node scripts/bench-harden.mjs --intensity=bankrupt --runs=5`.

### ബ്ലാക്ക്-ബോക്സ് ഏജന്റ് റെഡ്-ബ്ലൂ മൂല്യനിർണ്ണയവും യഥാർത്ഥ ഏജന്റ് ബേസ്ലൈനും

രണ്ട് റൗണ്ടുകളുള്ള മൂല്യനിർണ്ണയത്തിൽ (PR #345), നാല് സ്വതന്ത്ര ബ്ലാക്ക്-ബോക്സ് റെഡ്-ടീം ഏജന്റുകൾ മൂന്ന് ഹാർഡൻഡ് ആന്തരിക ടാർഗെറ്റുകളെ (Node CJS, ESM+WASM, Python) ആക്രമിച്ചു. റൗണ്ട് 1-ൽ മുഴുവൻ രഹസ്യങ്ങളും വീണ്ടെടുത്തു, ഷീൽഡിന്റെ 97.6%–99.98% ഭാഗം stripping ചെയ്തു; പരിഹാരങ്ങൾക്ക് ശേഷം റൗണ്ട് 2 (പുതിയ സീഡുകൾ) ഇനിപ്പറയുന്നവ തടയുന്നു:

- JS low-byte seed pinning / high-bit (8..31) flips: 0/24 രഹസ്യ വീണ്ടെടുക്കലുകൾ (garbage അല്ലെങ്കിൽ decoy URL-കൾ).
- ഡീബഗ്/പ്രീലോഡ് ഫ്ലാഗുകൾ (`--inspect`, `--import`, `--require`, `-r`, `NODE_OPTIONS`): fail-closed (exit 1).
- ബാഹ്യ ESM wrapper `fs` `Proxy` ഹൂക്കുകൾ: native `util.types.isProxy` വഴി കണ്ടെത്തുന്നു.
- Python plaintext രഹസ്യ grep, self-seal/warm-up stripping: plaintext രഹസ്യങ്ങളില്ല; self-seal/warm-up മായ്ക്കുകയോ stub ചെയ്യുകയോ ചെയ്താൽ fail-closed ആയി നിർത്തുന്നു.
- WASM `bla.*`/`enclave.*` കസ്റ്റം-സെക്ഷൻ പ്രിഫിക്സ് stripping: സീഡിൽ നിന്ന് സൃഷ്ടിക്കുന്ന സാധാരണ സെക്ഷൻ പേരുകൾ; സെക്ഷനുകൾ നീക്കം ചെയ്താൽ sidecar ഹാഷ് ട്രിപ്പ് ചെയ്യുന്നു.
- Naive single-file അല്ലെങ്കിൽ sibling tampering: fail-closed SHA-256 mismatch.

White-box ceiling: intact റൺടൈം സീഡ് പൂർണ്ണമായും constant-fold ചെയ്യുന്ന, unkeyed in-band SHA-256 seals വീണ്ടും കണക്കുകൂട്ടുന്ന, അല്ലെങ്കിൽ മെമ്മറിയിൽ `Module.prototype._compile` ഹൂക്ക് ചെയ്യുന്ന (`node -e`) systematic ആക്രമണക്കാരന് client-side layer (~99% injected bytes) stripping ചെയ്യാൻ കഴിയും. യഥാർത്ഥ signing keys-യും crown-jewel രഹസ്യങ്ങളും ഒരു സർവറിൽ സൂക്ഷിക്കുക. BLA v3.6.0-ൽ ഒരു സ്വതന്ത്ര shell-agent പഠനത്തിൽ (issue #319, 3 runs/target), default score gate പാസ്കരിച്ച 4 ടാർഗെറ്റുകളിൽ median input tokens 1.86×–3.58× കൂടി (SQLite-ൽ 1.18×), 15 hardened reconstructions എല്ലാം 12/12 functional checks പാസ്കരിച്ചു.

പൂർണ്ണ വിശദാംശങ്ങൾ: [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [Empirical REA റിപ്പോർട്ട്](../redteam/empirical-rea-validation.md).

<a id="faq"></a>

## പതിവ് ചോദ്യങ്ങൾ (FAQ)

<details>
<summary><strong>ഏത് ഏജന്റുകൾക്ക് BLA ഉപയോഗിക്കാം?</strong></summary>

ലോക്കൽ MCP സർവറുകളോ `SKILL.md` വർക്ക്ഫ്ലോകളോ സപ്പോർട്ട് ചെയ്യുന്ന ഏത് ഏജന്റും (Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Google Antigravity, OpenCode, VS Code, GitHub Copilot CLI). `npx bla-agents setup` റൺ ചെയ്യുക.

</details>

<details>
<summary><strong>BLA ആപ്പ് സ്ലോ ആക്കുകയോ റൺടൈം ഔട്ട്പുട്ട് മാറ്റുകയോ ചെയ്യുമോ?</strong></summary>

ബിസിനസ് ഹോട്ട് ലൂപ്പുകൾ ബാധിക്കപ്പെടില്ല: budget breakers $O(1)$ opaque predicates ($7x^2 - 1 \neq y^2 \pmod 7$) ഉം inert metadata-യും നിന്ന് പിന്നിലാണ്, 16 ബെഞ്ച്മാർക്ക് ടാർഗെറ്റുകളും 100% input/output തുല്യത നിലനിർത്തുന്നു. Short-lived CLI പ്രോസസ്സുകൾ ഒരു തവണ preamble startup/parse ചെലവ് നൽകുന്നു (21-മോഡ്യൂൾ JS ഫിക്കസ്റ്ററിൽ പ്രോസസ് സ്റ്റാർട്ടപ്പ് 1.16×–1.32× ആയി അളന്നു).

</details>

<details>
<summary><strong>Hopper, Ghidra, IDA, WABT എന്നിവ ഇൻസ്റ്റാൾ ചെയ്യേണ്ടതുണ്ടോ?</strong></summary>

വേണ്ട. 26 ഫോർമാറ്റ് ഷീൽഡുകളും `bla-agents`-ൽ നേരിട്ട് ബിൽറ്റ്-ഇൻ ആയിട്ടുണ്ട്, ബാഹ്യ dependencies ഇല്ല.

</details>

<details>
<summary><strong>BLA എന്റെ സോഴ്സ് കോഡോ ബൈനറികളോ എവിടെയും അപ്ലോഡ് ചെയ്യുമോ?</strong></summary>

ഒരിക്കലും ഇല്ല. മുഴുവൻ പ്രവർത്തനങ്ങളും 100% ലോക്കലായി നിങ്ങളുടെ മെഷീനിൽ നടക്കുന്നു.

</details>

<a id="documentation"></a>

## ഡോക്യുമെന്റേഷൻ

- [ഇൻസ്റ്റലേഷനും ഏജന്റ് സജ്ജീകരണവും](../installation.md)
- [CLI & 31-ടൂൾ MCP കാറ്റലോഗ്](../cli-and-mcp.md)
- [Counter-REA സാങ്കേതിക ഡിഫൻസ് മാട്രിക്സ്](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [Empirical REA & റെഡ്-ബ്ലൂ റിപ്പോർട്ട്](../redteam/empirical-rea-validation.md)
- [ഡിസ്ക്ലെയ്മർ](../../DISCLAIMER.md) · [MIT ലൈസൻസ്](../../LICENSE)

## സ്റ്റാർ ചരിത്രം

[`qybaihe/bla`](https://github.com/qybaihe/bla) യുടെ GitHub സ്റ്റാർ വളർച്ച [Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) വരയ്ക്കുന്നു. ചിത്രം ഏകദേശം ഒരു ദിവസം കാഷ് ചെയ്യപ്പെടുന്നു; സെക്കൻഡ് തോറുമുള്ള എണ്ണമല്ല. മുഴുവൻ ചരിത്രത്തിന് ചിത്രം തുറക്കുക.

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="qybaihe/bla റെപ്പോസിറ്ററിയുടെ സ്റ്റാർ ചരിത്ര ഗ്രാഫ്" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
