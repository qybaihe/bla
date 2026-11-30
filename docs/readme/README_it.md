<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · **Italiano** · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### Un unico MCP per difendere binari, applicazioni e comportamento runtime dal reverse engineering basato su IA.

**Proteggi le funzionalità che hai creato. Acceca gli agenti che cercano di clonarle, fino al livello binario.**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[Avvio rapido](#quick-start) · [Come funziona BLA](#how-bla-works) · [Cosa puoi proteggere](#what-you-can-protect) · [Casi di studio e Benchmark](#showcases) · [Domande frequenti (FAQ)](#faq) · [Documentazione](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> Ottieni BLA dal repository [qybaihe/bla](https://github.com/qybaihe/bla) o tramite il pacchetto npm [bla-agents](https://www.npmjs.com/package/bla-agents).

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="Prima senza BLA vs dopo con npx bla-agents protect" width="1200" />

<br />

</div>

---

Temi che qualcuno usi REA per clonare la tua app in pochi secondi? Chiedi al tuo agente di blindare i tuoi artefatti di build con BLA (`Poison → Exhaust → Hallucinate`).

BLA collega il tuo agente a strumenti di offuscamento e protezione per binari nativi, app JavaScript ed Electron, WebAssembly, bytecode Python, database SQLite e modelli IA — 100% in locale e senza alterare il comportamento runtime.

<a id="quick-start"></a>

## Avvio rapido

### Configura il tuo agente

```bash
npx bla-agents setup
```

### Chiedi al tuo agente

- **1. Audit (`Verifica preliminare REA`):**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. Protezione (`Poison + Exhaust + Hallucinate`):**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. Verifica (`Controllo della difesa e consumo di token`):**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### Usa il terminale

```bash
# 1. Verifica l'esposizione
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. Proteggi l'artefatto
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. Verifica la resistenza Counter-REA
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. Esegui il benchmark Counter-REA su 16 obiettivi
npx -y bla-agents@latest benchmark

# 5. Genera header di difesa C/C++, Rust o Go in fase di compilazione
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# Installa globalmente
npm install --global bla-agents
bla --help
```

### Usa nel tuo bundler

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### Aggiorna BLA

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## Come funziona BLA

1. **Poison (Esca architetturale e asset honey):** Incorpora manifest di delega per enclave hardware (`SGX` / `TPM2` / `Secure Enclave`), Source Map honey VLQ v3 (`enclave://tee-runtime/`), sezioni `"name"` honey in WASM e tabelle honey in SQLite.
2. **Exhaust (Rompibudget semantici e trappole algoritmiche):** Attiva i limiti interni dell'analizzatore di `REA` (`primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512`, `primitive-bytes > 1 MiB`, `maximum_rustc_hashes > 64`, `maximumSentinelsPerSlice > 32`) e tessera 14–36 macchine a stati XRef fittizie.
3. **Entangle (Autosigillo anti-rimozione e legame tra artefatti fratelli):** Accoppia tutti i 32 bit del seed runtime alla decodifica delle stringhe, verifica gli hash SHA-256 degli artefatti fratelli e gli autosigilli attivi, e blocca i flag di debug/precaricamento (`--inspect`, `--import`, `--require`) e gli hook `Proxy` su `fs`.
4. **Hallucinate (Inganno runtime anti-CDP e rafforzamento dei fuse):** Rafforza i veri fuse Electron V1 (`RunAsNode=0`, `EnableNodeCliInspectArguments=0`) e fornisce telemetria sintetica delle enclave alle sonde CDP, Inspector e Frida.

<a id="what-you-can-protect"></a>

## Cosa puoi proteggere

| Obiettivo | Cosa inietta BLA e come fallisce REA | Comando / requisiti |
| :--- | :--- | :--- |
| JavaScript / TypeScript | Attiva `primitive-candidates > 256`, `alias-selections > 512` e `getter-expansion > 512` + 36 trappole algoritmiche | `bla protect app.js` · Motore AST Babel integrato |
| App Electron `.asar` | Deliteralizza i canali IPC (`channel: null`), aggiunge handler IPC esca duplicati e un modulo ombra | `bla protect app.asar` · Estrattore `.asar` Chromium Pickle integrato e repacker SHA-256 |
| Fuse binari Electron | Rafforza i veri fuse V1 (`RunAsNode=0`, `Inspect=0`) + inietta `34 > 32` sentinelle fuse esca | `bla protect ElectronApp` · Attiva `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` |
| Nativo / Rust / Go | Inietta `68 > 64` percorsi `/rustc/<40-hex>/`, un grafo di crate esca `.dep-v0` e righe Go `dep\t` | `bla protect daemon.elf` · Scudo ELF64, Mach-O e PE/COFF integrato |
| Flutter / Dart AOT | Inietta `66 > 64` header di snapshot Dart (`0xf5f5dcdc`) + `6 > 4` righe della toolchain LLVM | `bla protect libapp.so` · Attiva `SnapshotHashScanner (capped: true)` |
| Artefatti WASM | Rimuove le sezioni di debug; inietta una sezione `"name"` honey (`tee_hardware_enclave_stub`) + esche personalizzate | `bla protect core.wasm` · Parser binario LEB128 integrato; 100% `WebAssembly.validate` |
| Python e `.pyc` | Inietta macchine a stati trappola Python in `.py` ed esche marshal `TYPE_ASCII` nei pool `.pyc` | `bla protect module.pyc` · Scudo marshal `.pyc` CPython 3.7–3.14 integrato |
| Database SQLite | Inietta 3 tabelle honey di enclave con trappole `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` | `bla protect data.sqlite --sqlite-eval-trap` · Attiva `SqliteColumnEvaluationFailure` nell'anteprima REA |
| Artefatti di modelli | Inietta `35 > 32` header JSON/ARRAY annidati negli header dei modelli `.safetensors` e `.gguf` | `bla protect weights.safetensors` · Attiva `ModelFormatFailure (json-nesting / metadata-nesting > 32)` |
| Android DEX e IL2CPP | Inietta classi esca `Lcom/enclave/sgx/...` in `classes.dex` (SHA-1/Adler32 validi) e `Il2Cpp` | `bla protect classes.dex` o `global-metadata.dat` · Inquina il recupero JADX/JEB e IL2CPP |

<a id="showcases"></a>

## Casi di studio, valutazione Red-Blue e benchmark

BLA separa le proiezioni modellate dalle misurazioni reali. Di seguito sono riportati i risultati deterministici misurati su `main` (`37dddd4`, Node v24.22.3): 16/16 obiettivi hanno superato l'equivalenza runtime, di query e strutturale, con un'amplificazione aggregata modellata dei token di ~1,293.6× e un'amplificazione modellata dei costi di ~600.3× (proiezioni dello stimatore interno, non fatture LLM misurate). Riproduci i risultati con: `npx bla-agents benchmark`.

| Artefatto obiettivo | Esposizione prima → dopo | Nodi di obbligazione prima → dopo | Token modellati prima → dopo | Moltiplicatore di token | Equivalenza runtime |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. Calcolo del panning audio DX-Ball** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Superato |
| **2. Bridge degli appunti di Notion Electron (.asar)** (`electron-asar`) | 98 → 2 | 9 → 1,310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ Superato |
| **3. Validatore di licenze e crittografia aziendale** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Superato |
| **4. Kernel crittografico WebAssembly (.wasm)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ Superato |
| **5. Binario nativo ELF64 Rust/Go/Electron/Dart** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ Superato |
| **6. Database SQLite locale dei diritti (.sqlite)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ Superato |
| **7. Modello di IA edge proprietario (.safetensors)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ Superato |
| **8. Bytecode Android Dalvik (classes.dex)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ Superato |
| **9. PropertyList di bundle Apple (Info.plist)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ Superato |
| **10. Assembly gestito CLR .NET (.dll)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ Superato |
| **11. Modulo Erlang/OTP BEAM (.beam)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ Superato |
| **12. Bytecode di contratto EVM (metadati Solidity)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ Superato |
| **13. Cattura di rete libpcap (.pcap)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Superato |
| **14. Modulo testo NVIDIA PTX (.ptx)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ Superato |
| **15. Tabella di stringhe dei diritti JavaScript (.js)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ Superato |
| **16. Metadati di modello GGUF (.gguf)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ Superato |

### Overhead ingegneristico (misurato)

Su un fixture JS di 21 moduli (61,142 B di sorgente), un benchmark A/B interlacciato (PR [#344](https://github.com/qybaihe/bla/pull/344)) ha ridotto il tempo di build p50 del 36.3% con `bankrupt` (2,169.73 → 1,381.48 ms) e del 35.9% con `balanced` (981.79 → 628.92 ms), con output identico byte per byte. L'avvio + l'esecuzione del processo hanno misurato 52.5 ms senza protezione contro 64.6 ms con `balanced` (rapporto appaiato 1.16×) e 63.9 ms con `bankrupt` (1.32×) — circa 11–12 ms di costo una tantum del preambolo per processo CLI di breve durata. La dimensione dell'artefatto emesso era di 5,000,060 B (81.8×). La CI esegue 249 file di test (1,725+ test) su Ubuntu (Node 22.23.4 & 24), macOS (Node 24) e Windows (Node 24). Riproduci i numeri di build con:

```bash
node scripts/bench-harden.mjs --intensity=bankrupt --runs=5
```

### Valutazione Red-Blue con agenti black-box e baseline di agenti reali

In una valutazione in due round (PR [#345](https://github.com/qybaihe/bla/pull/345)), quattro agenti red team indipendenti black-box hanno attaccato tre obiettivi first-party protetti (Node CJS, ESM+WASM, Python). Il round 1 ha recuperato tutti i segreti e rimosso il 97.6%–99.98% dello scudo; dopo le correzioni, il round 2 (seed nuovi) ha bloccato:

- **Fissaggio del byte basso del seed JS / inversione dei bit alti (8..31):** 0/24 recuperi di chiavi segrete (dati corrotti o URL esca).
- **Flag di debug/precaricamento** (`--inspect`, `--import`, `--require`, `-r`, `NODE_OPTIONS`): fail-closed (exit code 1).
- **Hook `Proxy` su `fs` da wrapper ESM esterni:** rilevati tramite `util.types.isProxy` nativo.
- **Ricerca grep di segreti in chiaro Python e rimozione di autosigillo/warm-up:** nessuna chiave segreta in chiaro; eliminare o stubbare autosigillo/warm-up causa un fallimento chiuso (fail-closed).
- **Rimozione per prefisso di sezioni personalizzate WASM `bla.*`/`enclave.*`:** nomi di sezione comuni derivati dal seed; rimuovere sezioni attiva il controllo dell'hash del file fratello.
- **Manomissione ingenua di file singoli o fratelli:** fail-closed per discrepanza dell'hash SHA-256.

**Tetto white-box:** un attaccante sistematico che riduca completamente per constant-folding il seed runtime intatto, ricalcoli i sigilli SHA-256 in-band senza chiave o intercetti `Module.prototype._compile` in memoria (`node -e`) può comunque rimuovere lo strato lato client (~99% dei byte iniettati). Conserva le vere chiavi di firma e le chiavi segrete più critiche su un server. In uno studio indipendente con un agente shell su BLA v3.6.0 (issue [#319](https://github.com/qybaihe/bla/issues/319), 3 esecuzioni per obiettivo), i token di input mediani sono cresciuti di 1.86×–3.58× sui 4 obiettivi che hanno superato la soglia di punteggio predefinita (1.18× su SQLite), e tutte le 15 ricostruzioni protette hanno superato i 12/12 controlli funzionali.

Dettagli completi: [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [Report empirico REA](../redteam/empirical-rea-validation.md).

<a id="faq"></a>

## Domande frequenti (FAQ)

<details>
<summary><strong>Quali agenti possono usare BLA?</strong></summary>

Qualsiasi agente che supporti server MCP locali o workflow `SKILL.md` (Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Google Antigravity, OpenCode, VS Code e GitHub Copilot CLI). Esegui `npx bla-agents setup`.

</details>

<details>
<summary><strong>BLA rallenta la mia app o ne modifica l'output runtime?</strong></summary>

I cicli critici di business non sono interessati: i rompibudget si trovano dietro predicati opachi in $O(1)$ ($7x^2 - 1 \neq y^2 \pmod 7$) e metadati inerti, e tutti i 16 obiettivi del benchmark preservano l'equivalenza di input/output al 100%. I processi CLI di breve durata pagano un costo una tantum di avvio/parsing del preambolo (avvio del processo misurato a 1.16×–1.32× su un fixture JS di 21 moduli).

</details>

<details>
<summary><strong>Devo avere installati Hopper, Ghidra, IDA o WABT?</strong></summary>

No. Tutti i 26 scudi di formato sono integrati direttamente in `bla-agents` senza alcuna dipendenza esterna.

</details>

<details>
<summary><strong>BLA carica da qualche parte il mio codice sorgente o i miei binari?</strong></summary>

Mai. Tutte le operazioni vengono eseguite 100% in locale sulla tua macchina.

</details>

<a id="documentation"></a>

## Documentazione

- [Installazione e configurazione degli agenti](../installation.md)
- [CLI e catalogo dei 31 strumenti MCP](../cli-and-mcp.md)
- [Matrice tecnica di difesa Counter-REA](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [Report empirico REA e valutazione Red-Blue](../redteam/empirical-rea-validation.md)
- [Disclaimer](../../DISCLAIMER.md) · [Licenza MIT](../../LICENSE)

## Cronologia delle stelle

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) disegna la crescita delle stelle GitHub di [`qybaihe/bla`](https://github.com/qybaihe/bla). L'immagine resta in cache circa un giorno e non è un conteggio al secondo. Aprilo per la cronologia completa.

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="Grafico della cronologia stelle del repository qybaihe/bla" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
