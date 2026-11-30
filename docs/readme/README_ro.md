<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · **Română**

# BLA: Blind LLM Agents

### Un singur MCP pentru protejarea fișierelor binare, aplicațiilor și comportamentului runtime împotriva ingineriei inverse cu AI.

**Lansează funcționalitatea pe care ai construit-o. Orbește agenții care încearcă să o cloneze, până la nivel binar.**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[Pornire rapidă](#quick-start) · [Cum funcționează BLA](#how-bla-works) · [Ce poți proteja](#what-you-can-protect) · [Studii de caz și Benchmark-uri](#showcases) · [Întrebări frecvente (FAQ)](#faq) · [Documentație](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> Obține BLA din [qybaihe/bla](https://github.com/qybaihe/bla) sau din [pachetul bla-agents pe npm](https://www.npmjs.com/package/bla-agents).

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="Înainte de BLA vs După npx bla-agents protect" width="1200" />

<br />

</div>

---

Te îngrijorează că cineva va folosi REA pentru a-ți clona aplicația în câteva secunde? Cere-i agentului tău să-ți protejeze artefactele de compilare cu BLA (`Poison → Exhaust → Entangle`).

BLA conectează agentul tău la instrumente pentru protejarea fișierelor binare native, aplicațiilor JavaScript și Electron, WebAssembly, bytecode Python, bazelor de date SQLite și modelelor AI local, păstrând 100% comportamentul original.

<a id="quick-start"></a>

## Pornire rapidă

### Configurează agentul

```bash
npx bla-agents setup
```

### Cere-i agentului tău

- **1. Audit (`Audit preliminar REA`):**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. Protejare (`Poison + Exhaust + Entangle`):**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. Verificare (`Verificarea apărării și consumul de tokenuri`):**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### Folosește terminalul

```bash
# 1. Auditează expunerea
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. Protejează artefactul
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. Verifică rezistența Counter-REA
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. Rulează benchmark-ul Counter-REA pe 16 ținte
npx -y bla-agents@latest benchmark

# 5. Generează headere de apărare C/C++, Rust sau Go la compilare
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# Instalare globală
npm install --global bla-agents
bla --help
```

### Folosește în bundler

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### Actualizează BLA

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## Cum funcționează BLA

1. **Poison (Chaff arhitectural și active-capcană):** Încorporează manifeste de delegare pentru enclave hardware (`SGX` / `TPM2` / `Secure Enclave`), hărți sursă-capcană VLQ v3 (`enclave://tee-runtime/`), secțiuni `"name"`-capcană în WASM și tabele-capcană în SQLite.
2. **Exhaust (Spărgătoare de bugete semantice și capcane algoritmice de timp):** Declanșează limitele interne ale analizorului `REA` (`primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512`, `primitive-bytes > 1 MiB`, `maximum_rustc_hashes > 64`, `maximumSentinelsPerSlice > 32`) și împletește mașini de stări false de referințe încrucișate (XRef).
3. **Entangle (Autosigilare antistrip și legare de sidecar-uri):** Cuplază toți cei 32 de biți ai seminței de la timpul de execuție în decodarea șirurilor de caractere, verifică hash-urile SHA-256 ale fișierelor asociate și autosigilările active și blochează flagurile de depanare/preîncărcare (`--inspect`, `--import`, `--require`) și hook-urile `Proxy` pe `fs`.

<a id="what-you-can-protect"></a>

## Ce poți proteja

| Țintă | Ce injectează BLA și cum eșuează REA | Comandă / cerințe |
| :--- | :--- | :--- |
| JavaScript / TypeScript | Declanșează `primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512` + 36 de tarpituri | `bla protect app.js` · Motor Babel AST integrat |
| Aplicații Electron `.asar` | Elimină literalii canalelor IPC (`channel: null`), adaugă handler-e IPC-capcană duplicate și un modul-umbră | `bla protect app.asar` · Despachetator Chromium Pickle `.asar` și repacker SHA-256 integrate |
| Fuse-uri binare Electron | Întărește fuse-urile reale V1 (`RunAsNode=0`, `Inspect=0`) + injectează `34 > 32` de centinele capcană pentru fuse-uri | `bla protect ElectronApp` · Declanșează `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` |
| Native / Rust / Go | Injectează `68 > 64` căi `/rustc/<40-hex>/`, graf de crate-uri `.dep-v0` capcană și linii `dep\t` Go | `bla protect daemon.elf` · Scut integrat ELF64, Mach-O și PE/COFF |
| Flutter / Dart AOT | Injectează `66 > 64` headere de snapshot Dart (`0xf5f5dcdc`) + `6 > 4` linii de toolchain LLVM | `bla protect libapp.so` · Declanșează `SnapshotHashScanner (capped: true)` |
| Artefacte WASM | Elimină secțiunile de debug; injectează secțiunea `"name"`-capcană (`tee_hardware_enclave_stub`) + chaff personalizat | `bla protect core.wasm` · Parser binar LEB128 integrat; 100% `WebAssembly.validate` |
| Python și `.pyc` | Injectează mașini de stări tarpit Python în `.py` și chaff marshal `TYPE_ASCII` în pool-urile `.pyc` | `bla protect module.pyc` · Scut integrat de marshal `.pyc` pentru CPython 3.7–3.14 |
| Baze de date SQLite | Injectează 3 tabele-capcană de enclavă cu capcane `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` | `bla protect data.sqlite --sqlite-eval-trap` · Declanșează `SqliteColumnEvaluationFailure` în previzualizarea REA |
| Artefacte de model | Injectează `35 > 32` headere JSON/ARRAY imbricate în headerele modelelor `.safetensors` și `.gguf` | `bla protect weights.safetensors` · Declanșează `ModelFormatFailure (json-nesting / metadata-nesting > 32)` |
| Android DEX și IL2CPP | Injectează clase-capcană `Lcom/enclave/sgx/...` în `classes.dex` (SHA-1/Adler32 valide) și `Il2Cpp` | `bla protect classes.dex` sau `global-metadata.dat` · Poluează recuperarea JADX/JEB și IL2CPP |

<a id="showcases"></a>

## Studii de caz, evaluare Red-Blue și benchmark-uri

BLA separă proiecțiile modelate de măsurătorile reale. Mai jos sunt rezultatele deterministe măsurate pe `main` (`37dddd4`, Node v24.22.3): 16/16 ținte au trecut verificarea de echivalență la rulare, interogare și structură, cu o amplificare agregată modelată a tokenurilor de ~1,293.6× și o amplificare modelată a costului de ~600.3× (proiecții ale estimatorului intern, nu facturi LLM măsurate). Reproduce cu:

```bash
npx bla-agents benchmark
```

| Artefact țintă | Expunere înainte → după | Noduri de obligație înainte → după | Tokenuri modelate înainte → după | Multiplicator de tokenuri | Echivalență la rulare |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. Calcul de panoramare audio DX-Ball** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Trecut |
| **2. Punte de clipboard Electron Notion (.asar)** (`electron-asar`) | 98 → 2 | 9 → 1310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ Trecut |
| **3. Validator enterprise de licențe și criptografie** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Trecut |
| **4. Kernel criptografic WebAssembly (.wasm)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ Trecut |
| **5. Fișier binar nativ ELF64 Rust/Go/Electron/Dart** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ Trecut |
| **6. Bază de date locală de licențe SQLite (.sqlite)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ Trecut |
| **7. Model AI de edge proprietar (.safetensors)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ Trecut |
| **8. Bytecode Android Dalvik (classes.dex)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ Trecut |
| **9. PropertyList de bundle Apple (Info.plist)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ Trecut |
| **10. Assembly CLR gestionat .NET (.dll)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ Trecut |
| **11. Modul BEAM Erlang/OTP (.beam)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ Trecut |
| **12. Bytecode de contract EVM (metadate Solidity)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ Trecut |
| **13. Captură de rețea libpcap (.pcap)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Trecut |
| **14. Modul text NVIDIA PTX (.ptx)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ Trecut |
| **15. Tabel de șiruri de licență JavaScript (.js)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ Trecut |
| **16. Metadate de model GGUF (.gguf)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ Trecut |

### Cost suplimentar de inginerie (măsurat)

Pe un fixture JS cu 21 de module (61,142 B cod sursă), benchmark-ul A/B intercalat (PR #344) a redus timpul median (p50) de compilare cu 36,3% în modul `bankrupt` (2,169.73 → 1,381.48 ms) și cu 35,9% în modul `balanced` (981.79 → 628.92 ms), cu ieșire identică octet cu octet. Pornirea procesului + execuția au măsurat 52.5 ms fără protecție față de 64.6 ms în `balanced` (raport împerecheat 1.16×) și 63.9 ms în `bankrupt` (1.32×) — aproximativ 11–12 ms cost unic de preambul per proces CLI de scurtă durată. Dimensiunea artefactului generat a fost de 5,000,060 B (81.8×). CI-ul rulează 249 de fișiere de test (peste 1,725 de teste) pe Ubuntu (Node 22.23.4 și 24), macOS (Node 24) și Windows (Node 24). Reproduce cifrele de compilare cu:

```bash
node scripts/bench-harden.mjs --intensity=bankrupt --runs=5
```

### Evaluare Red-Blue cu agenți black-box și linie de bază cu agenți reali

Într-o evaluare în două runde (PR #345), patru agenți red-team black-box independenți au atacat trei ținte proprii protejate (Node CJS, ESM+WASM, Python). Runda 1 a recuperat toate secretele și a decojit 97.6%–99.98% din scut; după remedieri, Runda 2 (semințe noi) a blocat:

- Fixarea octetului inferior al seminței în JS / inversarea biților superiori (8..31): 0/24 recuperări de secrete (URL-uri corupte sau capcană).
- Flaguri de depanare/preîncărcare (`--inspect`, `--import`, `--require`, `-r`, `NODE_OPTIONS`): eșec închis (fail-closed, cod de ieșire 1).
- Hook-uri `Proxy` pe `fs` prin wrapper ESM extern: detectate prin `util.types.isProxy` nativ.
- Căutarea secretelor în text clar în Python și eliminarea autosigilării/încălzirii: nicio cheie secretă în text clar; ștergerea sau înlocuirea cu stub a autosigilării/încălzirii eșuează închis.
- Eliminarea secțiunilor customizate WASM după prefixul `bla.*`/`enclave.*`: nume de secțiuni obișnuite derivate din sămânță; eliminarea secțiunilor declanșează hash-ul sidecar-ului.
- Manipularea naivă a unui singur fișier sau a fișierelor asociate: eșec închis din cauza nepotrivirii SHA-256.

Plafonul white-box: un atacator sistematic care reduce la constante semința intactă de la timpul de execuție, recalculează sigiliile SHA-256 în bandă fără cheie sau interceptează `Module.prototype._compile` în memorie (`node -e`) poate încă decoji stratul de pe client (~99% din octeții injectați). Păstrează cheile reale de semnare și secretele critice pe un server. Într-un studiu independent cu agent de shell pe BLA v3.6.0 (issue #319, 3 rulări/țintă), tokenurile mediane de intrare au crescut de 1.86×–3.58× pe cele 4 ținte care au trecut filtrul de scor implicit (1.18× pe SQLite), iar toate cele 15 reconstrucții protejate au trecut 12/12 verificări funcționale.

Detalii complete: [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [Raport empiric REA](../redteam/empirical-rea-validation.md).

<a id="faq"></a>

## Întrebări frecvente (FAQ)

<details>
<summary><strong>Ce agenți pot folosi BLA?</strong></summary>

Orice agent care suportă servere MCP locale sau fluxuri de lucru `SKILL.md` (Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Google Antigravity, OpenCode, VS Code și GitHub Copilot CLI). Rulează `npx bla-agents setup`.

</details>

<details>
<summary><strong>BLA încetinește aplicația mea sau îi schimbă ieșirea la rulare?</strong></summary>

Buclele fierbinți de business nu sunt afectate: spărgătoarele de buget stau în spatele unor predicate opace $O(1)$ ($7x^2 - 1 \neq y^2 \pmod 7$) și a unor metadate inerte, iar toate cele 16 ținte din benchmark păstrează 100% echivalență intrare/ieșire. Procesele CLI de scurtă durată plătesc un cost unic de pornire/parsare a preambulului (raport de pornire a procesului măsurat de 1.16×–1.32× pe un fixture JS cu 21 de module).

</details>

<details>
<summary><strong>Trebuie să am instalate Hopper, Ghidra, IDA sau WABT?</strong></summary>

Nu. Toate cele 26 de scuturi de format sunt integrate direct în `bla-agents`, fără nicio dependență externă.

</details>

<details>
<summary><strong>BLA încarcă codul meu sursă sau fișierele binare undeva?</strong></summary>

Niciodată. Toate operațiile rulează 100% local pe calculatorul tău.

</details>

<a id="documentation"></a>

## Documentație

- [Instalare și configurare agent](../installation.md)
- [Catalog CLI și MCP cu 31 de instrumente](../cli-and-mcp.md)
- [Matrice tehnică de apărare Counter-REA](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [Raport empiric REA și Red-Blue](../redteam/empirical-rea-validation.md)
- [Declinare de responsabilitate](../../DISCLAIMER.md) · [Licență MIT](../../LICENSE)

## Istoricul stelelor

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) desenează creșterea stelelor GitHub pentru [`qybaihe/bla`](https://github.com/qybaihe/bla). Imaginea este reținută în cache aproximativ o zi și nu este un contor pe secundă. Deschideți imaginea pentru istoricul complet.

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="Graficul istoricului de stele pentru depozitul qybaihe/bla" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
