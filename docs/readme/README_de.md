<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · **Deutsch** · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### Ein MCP zum Schutz von Binärdateien, Anwendungen und Laufzeitverhalten gegen KI-gestütztes Reverse Engineering.

**Schützen Sie Ihre Features. Machen Sie KI-Agenten bis auf die Binärebene blind.**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[Schnellstart](#quick-start) · [Wie BLA funktioniert](#how-bla-works) · [Was Sie schützen können](#what-you-can-protect) · [Showcases & Benchmarks](#showcases) · [Häufige Fragen (FAQ)](#faq) · [Dokumentation](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> Holen Sie sich BLA aus dem Repository [qybaihe/bla](https://github.com/qybaihe/bla) oder über das npm-Paket [bla-agents](https://www.npmjs.com/package/bla-agents).

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="Vorher ohne BLA vs. Nachher mit npx bla-agents protect" width="1200" />

<br />

</div>

---

Befürchten Sie, dass jemand REA auf Ihre ausgelieferte App ansetzt und Ihre Kernlogik in Sekunden klont? Härten Sie Ihre Build-Artefakte mit BLA (`Poison → Exhaust → Hallucinate`).

BLA verbindet Ihren Agenten mit Werkzeugen zur Verschleierung und zum Schutz nativer Binärdateien, JavaScript- und Electron-Apps, WebAssembly, Python-Bytecode, SQLite-Datenbanken und KI-Modelle – 100 % lokal und ohne Veränderung des Laufzeitverhaltens.

<a id="quick-start"></a>

## Schnellstart

### Agent einrichten

```bash
npx bla-agents setup
```

### Agenten beauftragen

- **1. Audit (`REA-Vorabprüfung`):**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. Härten (`Poison + Exhaust + Hallucinate`):**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. Verifizieren (`Abwehrkontrolle & Token-Verbrauch`):**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### Terminal verwenden

```bash
# 1. Exponierung prüfen
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. Artefakt härten
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. Counter-REA-Widerstand verifizieren
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. Counter-REA-Benchmark mit 16 Zielen ausführen
npx -y bla-agents@latest benchmark

# 5. Zur Kompilierzeit einbindbare Abwehr-Header für C/C++, Rust oder Go erzeugen
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# Global installieren
npm install --global bla-agents
bla --help
```

### Im Bundler verwenden

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### BLA aktualisieren

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## Wie BLA funktioniert

1. **Poison (Architektonisches Chaff & Honey-Assets):** Bettet Delegationsmanifeste für Hardware-Enklaven (`SGX` / `TPM2` / `Secure Enclave`), VLQ-v3-Honey-Source-Maps (`enclave://tee-runtime/`), Honey-`"name"`-Sektionen in WASM sowie Honey-Tabellen in SQLite ein.
2. **Exhaust (Semantische Budget-Brecher & Algorithmische Tarpits):** Löst die internen Analyselimits von `REA` aus (`primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512`, `primitive-bytes > 1 MiB`, `maximum_rustc_hashes > 64`, `maximumSentinelsPerSlice > 32`) und webt 14–36 gefälschte XRef-Zustandsautomaten ein.
3. **Entangle (Anti-Strip-Self-Seal & Sidecar-Bindung):** Koppelt alle 32 Bit des Laufzeit-Seeds in die String-Dekodierung ein, prüft SHA-256-Hashes benachbarter Artefakte sowie aktive Self-Seals und blockiert Debug-/Preload-Flags (`--inspect`, `--import`, `--require`) sowie `fs`-`Proxy`-Hooks.
4. **Hallucinate (Anti-CDP-Laufzeittäuschung & Fuse-Härtung):** Härtet echte Electron-V1-Fuse-Drähte (`RunAsNode=0`, `EnableNodeCliInspectArguments=0`) und liefert synthetische Enklaven-Telemetrie an CDP-, Inspector- und Frida-Sonden.

<a id="what-you-can-protect"></a>

## Was Sie schützen können

| Ziel | Was BLA injiziert und wie REA scheitert | Befehl / Voraussetzungen |
| :--- | :--- | :--- |
| JavaScript / TypeScript | Löst `primitive-candidates > 256`, `alias-selections > 512` und `getter-expansion > 512` aus + 36 Tarpits | `bla protect app.js` · Integrierte Babel-AST-Engine |
| Electron-`.asar`-Apps | Entliteralisiert IPC-Kanäle (`channel: null`), fügt doppelte Köder-IPC-Handler und ein Schattenmodul hinzu | `bla protect app.asar` · Integrierter Chromium-Pickle-`.asar`-Entpacker & SHA-256-Repacker |
| Electron-Binärfuses | Härtet echte V1-Fuses (`RunAsNode=0`, `Inspect=0`) + injiziert `34 > 32` Köder-Fuse-Sentinels | `bla protect ElectronApp` · Löst `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` aus |
| Nativ / Rust / Go | Injiziert `68 > 64` Pfade der Form `/rustc/<40-hex>/`, einen Köder-Crate-Graphen in `.dep-v0` & Go-`dep\t`-Zeilen | `bla protect daemon.elf` · Integrierter ELF64-, Mach-O- und PE/COFF-Schutz |
| Flutter / Dart AOT | Injiziert `66 > 64` Dart-Snapshot-Header (`0xf5f5dcdc`) + `6 > 4` LLVM-Toolchain-Zeilen | `bla protect libapp.so` · Löst `SnapshotHashScanner (capped: true)` aus |
| WASM-Artefakte | Entfernt Debug-Sektionen; injiziert Honey-`"name"`-Sektion (`tee_hardware_enclave_stub`) + benutzerdefiniertes Chaff | `bla protect core.wasm` · Integrierter LEB128-Binärparser; 100 % `WebAssembly.validate` |
| Python & `.pyc` | Injiziert Python-Tarpit-Zustandsautomaten in `.py` & `TYPE_ASCII`-Marshal-Chaff in `.pyc`-Pools | `bla protect module.pyc` · Integrierter CPython-3.7–3.14-`.pyc`-Marshal-Schutz |
| SQLite-Datenbanken | Injiziert 3 Enklaven-Honey-Tabellen mit `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL`-Fallen | `bla protect data.sqlite --sqlite-eval-trap` · Löst `SqliteColumnEvaluationFailure` in der REA-Vorschau aus |
| Modell-Artefakte | Injiziert `35 > 32` verschachtelte JSON-/ARRAY-Header in `.safetensors`- und `.gguf`-Modellheader | `bla protect weights.safetensors` · Löst `ModelFormatFailure (json-nesting / metadata-nesting > 32)` aus |
| Android DEX & IL2CPP | Injiziert `Lcom/enclave/sgx/...`-Köderklassen in `classes.dex` (gültige SHA-1-/Adler32-Prüfsummen) & `Il2Cpp` | `bla protect classes.dex` oder `global-metadata.dat` · Verunreinigt JADX/JEB- & IL2CPP-Rekonstruktion |

<a id="showcases"></a>

## Showcases, Red-Blue-Evaluation & Benchmarks

BLA trennt modellierte Projektionen von realen Messungen. Im Folgenden finden Sie die deterministischen Ergebnisse, gemessen auf `main` (`37dddd4`, Node v24.22.3): 16/16 Ziele haben die Laufzeit-, Abfrage- und strukturelle Gleichwertigkeit bestanden, mit einer modellierten Gesamt-Token-Verstärkung von ~1,293.6× und einer modellierten Kostenverstärkung von ~600.3× (interne Projektionen des Schätzmodells, keine gemessenen LLM-Abrechnungen). Reproduzieren Sie die Werte mit: `npx bla-agents benchmark`.

| Ziel-Artefakt | Exponierung vorher → nachher | Obligation-Knoten vorher → nachher | Modellierte Tokens vorher → nachher | Token-Multiplikator | Laufzeitgleichwertigkeit |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. DX-Ball-Sound-Pan-Berechnung** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Bestanden |
| **2. Notion-Electron-Zwischenablage-Bridge (.asar)** (`electron-asar`) | 98 → 2 | 9 → 1,310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ Bestanden |
| **3. Enterprise-Lizenz- & Kryptografie-Validator** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Bestanden |
| **4. WebAssembly-Krypto-Kernel (.wasm)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ Bestanden |
| **5. Native ELF64-Rust/Go/Electron/Dart-Binärdatei** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ Bestanden |
| **6. Lokale SQLite-Berechtigungsdatenbank (.sqlite)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ Bestanden |
| **7. Proprietäres Edge-KI-Modell (.safetensors)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ Bestanden |
| **8. Android-Dalvik-Bytecode (classes.dex)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ Bestanden |
| **9. Apple-Bundle-PropertyList (Info.plist)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ Bestanden |
| **10. .NET-verwaltete CLR-Assembly (.dll)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ Bestanden |
| **11. Erlang/OTP-BEAM-Modul (.beam)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ Bestanden |
| **12. EVM-Contract-Bytecode (Solidity-Metadaten)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ Bestanden |
| **13. libpcap-Netzwerkaufzeichnung (.pcap)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Bestanden |
| **14. NVIDIA-PTX-Textmodul (.ptx)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ Bestanden |
| **15. JavaScript-Berechtigungs-Stringtabelle (.js)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ Bestanden |
| **16. GGUF-Modellmetadaten (.gguf)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ Bestanden |

### Engineering-Overhead (gemessen)

Auf einem JS-Testfixture mit 21 Modulen (61,142 B Quellcode) senkte ein verschachteltes A/B-Benchmarking (PR [#344](https://github.com/qybaihe/bla/pull/344)) die Build-Wandzeit (p50) bei `bankrupt` um 36.3 % (2,169.73 → 1,381.48 ms) und bei `balanced` um 35.9 % (981.79 → 628.92 ms) bei byte-identischem Output. Prozessstart + Ausführung lagen ungehärtet bei 52.5 ms gegenüber 64.6 ms bei `balanced` (gepaartes Verhältnis 1.16×) und 63.9 ms bei `bankrupt` (1.32×) — etwa 11–12 ms einmaliger Präambel-Overhead pro kurzlebigem CLI-Prozess. Die Größe des erzeugten Artefakts betrug 5,000,060 B (81.8×). Die CI führt 249 Testdateien (1,725+ Tests) unter Ubuntu (Node 22.23.4 & 24), macOS (Node 24) und Windows (Node 24) aus. Reproduzieren Sie die Build-Werte mit:

```bash
node scripts/bench-harden.mjs --intensity=bankrupt --runs=5
```

### Black-Box-Agent-Red-Blue-Evaluation & Real-Agent-Baseline

In einer zweirundigen Evaluation (PR [#345](https://github.com/qybaihe/bla/pull/345)) griffen vier unabhängige Black-Box-Red-Team-Agenten drei gehärtete First-Party-Ziele an (Node CJS, ESM+WASM, Python). Runde 1 stellte alle geheimen Schlüssel wieder her und entfernte 97.6 %–99.98 % des Schutzschilds; nach den Fixes blockierte Runde 2 (frische Seeds):

- **JS-Low-Byte-Seed-Pinning / High-Bit-Flips (8..31):** 0/24 Wiederherstellungen geheimer Schlüssel (Datenmüll oder Köder-URLs).
- **Debug-/Preload-Flags** (`--inspect`, `--import`, `--require`, `-r`, `NODE_OPTIONS`): Fail-Closed (Exit-Code 1).
- **Externe ESM-Wrapper-`fs`-`Proxy`-Hooks:** Erkannt über natives `util.types.isProxy`.
- **Python-Klartextsuche nach geheimen Schlüsseln & Self-Seal-/Warm-up-Entfernung:** Keine Klartext-Schlüssel; das Löschen oder Stubben von Self-Seal/Warm-up führt zu einem Fail-Closed-Abbruch.
- **WASM-Präfix-Entfernung von `bla.*`-/`enclave.*`-Custom-Sektionen:** Seed-abgeleitete, unauffällige Sektionsnamen; das Entfernen von Sektionen löst den Sidecar-Hash aus.
- **Naive Manipulation einzelner Dateien oder Geschwister-Artefakte:** Fail-Closed bei SHA-256-Hash-Abweichung.

**White-Box-Obergrenze:** Ein systematischer Angreifer, der den intakten Laufzeit-Seed vollständig per Constant-Folding auswertet, unkeyed In-Band-SHA-256-Siegel neu berechnet oder `Module.prototype._compile` im Speicher hookt (`node -e`), kann die clientseitige Schicht weiterhin abziehen (~99 % der injizierten Bytes). Bewahren Sie echte Signierschlüssel und höchst sensible geheime Schlüssel auf einem Server auf. In einer unabhängigen Shell-Agent-Studie mit BLA v3.6.0 (Issue [#319](https://github.com/qybaihe/bla/issues/319), 3 Läufe pro Ziel) stiegen die medianen Eingabe-Tokens auf den 4 Zielen, die das Standard-Score-Gate bestanden, um das 1.86×–3.58×-Fache (1.18× auf SQLite); alle 15 gehärteten Rekonstruktionen bestanden 12/12 Funktionsprüfungen.

Vollständige Details: [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [Empirischer REA-Bericht](../redteam/empirical-rea-validation.md).

<a id="faq"></a>

## Häufige Fragen (FAQ)

<details>
<summary><strong>Welche Agenten können BLA nutzen?</strong></summary>

Jeder Agent, der lokale MCP-Server oder `SKILL.md`-Workflows unterstützt (Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Google Antigravity, OpenCode, VS Code und GitHub Copilot CLI). Führen Sie `npx bla-agents setup` aus.

</details>

<details>
<summary><strong>Verlangsamt BLA meine App oder verändert es deren Laufzeitausgabe?</strong></summary>

Geschäftslogik-Hot-Loops bleiben unbeeinflusst: Budget-Brecher sitzen hinter $O(1)$-opaque Prädikaten ($7x^2 - 1 \neq y^2 \pmod 7$) und inerten Metadaten, und alle 16 Benchmark-Ziele bewahren 100 % Ein-/Ausgabe-Gleichwertigkeit. Kurzlebige CLI-Prozesse zahlen einmalig Startup-/Parse-Kosten für die Präambel (gemessen 1.16×–1.32× Prozessstart auf einem JS-Fixture mit 21 Modulen).

</details>

<details>
<summary><strong>Muss ich Hopper, Ghidra, IDA oder WABT installiert haben?</strong></summary>

Nein. Alle 26 Format-Schutzschilder sind direkt in `bla-agents` integriert und haben keinerlei externe Abhängigkeiten.

</details>

<details>
<summary><strong>Lädt BLA meinen Quellcode oder meine Binärdateien irgendwohin hoch?</strong></summary>

Niemals. Alle Vorgänge laufen zu 100 % lokal auf Ihrem Rechner.

</details>

<a id="documentation"></a>

## Dokumentation

- [Installation und Agent-Einrichtung](../installation.md)
- [CLI und Katalog der 31 MCP-Tools](../cli-and-mcp.md)
- [Counter-REA-technische Abwehrmatrix](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [Empirischer REA- & Red-Blue-Bericht](../redteam/empirical-rea-validation.md)
- [Haftungsausschluss](../../DISCLAIMER.md) · [MIT-Lizenz](../../LICENSE)

## Star-Verlauf

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) zeichnet das GitHub-Star-Wachstum von [`qybaihe/bla`](https://github.com/qybaihe/bla). Das Bild wird etwa einen Tag gecacht und ist keine sekundenaktuelle Zahl. Die Grafik öffnet den vollständigen Verlauf.

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="Star-Verlauf des GitHub-Repositorys qybaihe/bla" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
