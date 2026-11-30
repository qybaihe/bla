<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · **Polski** · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### Jeden serwer MCP do ochrony plików binarnych, aplikacji i zachowania runtime przed inżynierią wsteczną AI.

**Chroń stworzone przez siebie funkcje. Oślepiaj agentów AI próbujących je sklonować, aż do poziomu binarnego.**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[Szybki start](#quick-start) · [Jak działa BLA](#how-bla-works) · [Co możesz chronić](#what-you-can-protect) · [Przykłady i benchmarki](#showcases) · [FAQ](#faq) · [Dokumentacja](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> Pobierz BLA z repozytorium [qybaihe/bla](https://github.com/qybaihe/bla) lub z [pakietu bla-agents w npm](https://www.npmjs.com/package/bla-agents).

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="Przed BLA vs Po npx bla-agents protect" width="1200" />

<br />

</div>

---

Obawiasz się, że ktoś użyje REA, aby sklonować Twoją aplikację w kilka sekund? Zabezpiecz swoje artefakty kompilacji za pomocą BLA (`Poison → Exhaust → Entangle`).

BLA łączy Twojego agenta z narzędziami do ochrony natywnych plików binarnych, aplikacji JavaScript i Electron, WebAssembly, bajtkodu Pythona, baz SQLite oraz modeli AI lokalnie, zachowując 100% oryginalnego działania.

<a id="quick-start"></a>

## Szybki start

### Skonfiguruj agenta

```bash
npx bla-agents setup
```

### Poproś swojego agenta

- **1. Audyt (`Audyt wstępny REA`):**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. Ochrona (`Poison + Exhaust + Entangle`):**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. Weryfikacja (`Weryfikacja obrony i zużycie tokenów`):**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### Użyj terminala

```bash
# 1. Audyt ekspozycji
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. Ochrona artefaktu
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. Weryfikacja odporności Counter-REA
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. Uruchomienie benchmarku Counter-REA na 16 celach
npx -y bla-agents@latest benchmark

# 5. Generowanie nagłówków obronnych C/C++, Rust lub Go w czasie kompilacji
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# Instalacja globalna
npm install --global bla-agents
bla --help
```

### Użyj w bundlerze

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### Aktualizacja BLA

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## Jak działa BLA

1. **Poison (Chaff architektoniczny i zasoby-putapki):** Osadza manifesty delegacji sprzętowych enklaw (`SGX` / `TPM2` / `Secure Enclave`), mapy źródeł-putapki VLQ v3 (`enclave://tee-runtime/`), sekcje-putapki `"name"` w WASM oraz tabele-putapki w SQLite.
2. **Exhaust (Łamacze budżetów semantycznych i algorytmiczne tarpity):** Przekracza wewnętrzne limity analizatora `REA` (`primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512`, `primitive-bytes > 1 MiB`, `maximum_rustc_hashes > 64`, `maximumSentinelsPerSlice > 32`) i splata fałszywe automaty stanów referencji krzyżowych (XRef).
3. **Entangle (Samouszczelnienie anty-strip i wiązanie plików towarzyszących):** Wiąże wszystkie 32 bity ziarna środowiska uruchomieniowego z dekodowaniem ciągów znaków, weryfikuje skróty SHA-256 plików towarzyszących i aktywne samouszczelnienia oraz blokuje flagi debugowania/wstępnego ładowania (`--inspect`, `--import`, `--require`) i hooki `Proxy` dla `fs`.

<a id="what-you-can-protect"></a>

## Co możesz chronić

| Cel | Co BLA wstrzykuje i jak zawodzi REA | Polecenie / wymagania |
| :--- | :--- | :--- |
| JavaScript / TypeScript | Przekracza `primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512` + 36 tarpitów | `bla protect app.js` · Wbudowany silnik Babel AST |
| Aplikacje Electron `.asar` | Usuwa literały kanałów IPC (`channel: null`), dodaje zduplikowane putapkowe handlery IPC i moduł-cień | `bla protect app.asar` · Wbudowany dekompresor Chromium Pickle `.asar` i repaker SHA-256 |
| Binaria fuses Electron | Wzmacnia prawdziwe fuses V1 (`RunAsNode=0`, `Inspect=0`) + wstrzykuje `34 > 32` putapkowych strażników fuses | `bla protect ElectronApp` · Wywołuje `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` |
| Natywne / Rust / Go | Wstrzykuje `68 > 64` ścieżek `/rustc/<40-hex>/`, putapkowy graf crate'ów `.dep-v0` i linie `dep\t` Go | `bla protect daemon.elf` · Wbudowana osłona ELF64, Mach-O i PE/COFF |
| Flutter / Dart AOT | Wstrzykuje `66 > 64` nagłówków migawek Dart (`0xf5f5dcdc`) + `6 > 4` linii toolchainu LLVM | `bla protect libapp.so` · Wywołuje `SnapshotHashScanner (capped: true)` |
| Artefakty WASM | Usuwa sekcje debugowania; wstrzykuje miodową sekcję `"name"` (`tee_hardware_enclave_stub`) + niestandardowy chaff | `bla protect core.wasm` · Wbudowany parser binarny LEB128; 100% `WebAssembly.validate` |
| Python i `.pyc` | Wstrzykuje automaty tarpitów Pythona do `.py` oraz chaff marshal `TYPE_ASCII` do pul `.pyc` | `bla protect module.pyc` · Wbudowana osłona marshalu `.pyc` CPython 3.7–3.14 |
| Bazy SQLite | Wstrzykuje 3 miodowe tabele enklawy z pułapkami `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` | `bla protect data.sqlite --sqlite-eval-trap` · Wywołuje `SqliteColumnEvaluationFailure` w podglądzie REA |
| Artefakty modeli | Wstrzykuje `35 > 32` zagnieżdżonych nagłówków JSON/ARRAY do nagłówków modeli `.safetensors` i `.gguf` | `bla protect weights.safetensors` · Wywołuje `ModelFormatFailure (json-nesting / metadata-nesting > 32)` |
| Android DEX i IL2CPP | Wstrzykuje putapkowe klasy `Lcom/enclave/sgx/...` do `classes.dex` (poprawne SHA-1/Adler32) i `Il2Cpp` | `bla protect classes.dex` lub `global-metadata.dat` · Zaśmieca odzyskiwanie w JADX/JEB i IL2CPP |

<a id="showcases"></a>

## Przykłady, ocena Red-Blue i benchmarki

BLA oddziela projekcje modelowe od pomiarów na żywo. Poniżej przedstawiono deterministyczne wyniki zmierzone na gałęzi `main` (`37dddd4`, Node v24.22.3): 16/16 celów przeszło weryfikację równoważności środowiska uruchomieniowego, zapytań i struktury, przy modelowanym łącznym wzmocnieniu tokenów ~1,293.6× i modelowanym wzmocnieniu kosztów ~600.3× (projekcje wewnętrznego estymatora, a nie rozliczane rachunki LLM). Odtwórz wyniki za pomocą:

```bash
npx bla-agents benchmark
```

| Artefakt docelowy | Ekspozycja przed → po | Węzły zobowiązań przed → po | Modelowane tokeny przed → po | Mnożnik tokenów | Równoważność w czasie wykonania |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. Obliczanie panoramowania dźwięku w DX-Ball** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Zaliczone |
| **2. Most schowka Electron w Notion (.asar)** (`electron-asar`) | 98 → 2 | 9 → 1310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ Zaliczone |
| **3. Korporacyjny walidator licencji i kryptografii** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Zaliczone |
| **4. Jądro kryptograficzne WebAssembly (.wasm)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ Zaliczone |
| **5. Natywny plik binarny ELF64 Rust/Go/Electron/Dart** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ Zaliczone |
| **6. Lokalna baza licencji SQLite (.sqlite)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ Zaliczone |
| **7. Własny model AI brzegowego (.safetensors)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ Zaliczone |
| **8. Bajtkod Android Dalvik (classes.dex)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ Zaliczone |
| **9. Apple Bundle PropertyList (Info.plist)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ Zaliczone |
| **10. Zarządzana biblioteka CLR .NET (.dll)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ Zaliczone |
| **11. Moduł BEAM Erlang/OTP (.beam)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ Zaliczone |
| **12. Bajtkod kontraktu EVM (metadane Solidity)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ Zaliczone |
| **13. Przechwytywanie sieci libpcap (.pcap)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Zaliczone |
| **14. Tekstowy moduł NVIDIA PTX (.ptx)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ Zaliczone |
| **15. Tabela ciągów licencji JavaScript (.js)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ Zaliczone |
| **16. Metadane modelu GGUF (.gguf)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ Zaliczone |

### Narzut inżynieryjny (zmierzony)

Na fiksturze JS z 21 modułami (61,142 B kodu źródłowego) przeplatany benchmark A/B (PR #344) skrócił medianę (p50) czasu zegarowego kompilacji o 36,3% w trybie `bankrupt` (2,169.73 → 1,381.48 ms) i o 35,9% w trybie `balanced` (981.79 → 628.92 ms) przy identycznym bajt po bajcie wyniku. Uruchomienie procesu + wykonanie zmierzono na 52.5 ms bez ochrony wobec 64.6 ms w `balanced` (iloraz parowany 1.16×) i 63.9 ms w `bankrupt` (1.32×) — około 11–12 ms jednorazowego kosztu preambuły na krótkotrwały proces CLI. Rozmiar wygenerowanego artefaktu wyniósł 5,000,060 B (81.8×). CI uruchamia 249 plików testowych (ponad 1,725 testów) na Ubuntu (Node 22.23.4 i 24), macOS (Node 24) i Windows (Node 24). Odtwórz wyniki kompilacji za pomocą:

```bash
node scripts/bench-harden.mjs --intensity=bankrupt --runs=5
```

### Czarnoskrzynkowa ocena Red-Blue agentów i linia odniesienia z prawdziwymi agentami

W dwuetapowej ocenie (PR #345) czterech niezależnych czarnoskrzynkowych agentów red team zaatakowało trzy własne zabezpieczone cele (Node CJS, ESM+WASM, Python). Runda 1 odzyskała wszystkie sekrety i zdjęła 97.6%–99.98% osłony; po poprawkach Runda 2 (świeże ziarna) zablokowała:

- Przypinanie młodszego bajtu ziarna w JS / odwracanie starszych bitów (8..31): 0/24 odzyskanych sekretów (śmieciowe lub putapkowe adresy URL).
- Flagi debugowania/wstępnego ładowania (`--inspect`, `--import`, `--require`, `-r`, `NODE_OPTIONS`): bezpieczna odmowa (fail-closed, kod wyjścia 1).
- Zewnętrzne hooki `Proxy` dla `fs` w opakowaniu ESM: wykrywane przez natywne `util.types.isProxy`.
- Wyszukiwanie jawnych sekretów w Pythonie oraz zdejmowanie samouszczelnienia/rozgrzewki: brak jawnych sekretów; usunięcie lub zastąpienie stubem samouszczelnienia/rozgrzewki kończy się bezpieczną odmową.
- Zdejmowanie niestandardowych sekcji WASM po prefiksie `bla.*`/`enclave.*`: zwyczajne nazwy sekcji wyprowadzone z ziarna; usunięcie sekcji narusza skrót pliku towarzyszącego.
- Naiwna modyfikacja pojedynczego pliku lub plików towarzyszących: bezpieczna odmowa z powodu niezgodności SHA-256.

Sufit białej skrzynki (white-box): systematyczny atakujący, który w pełni zwinie stałe nienaruszonego ziarna środowiska uruchomieniowego, przeliczy niekluczowane pieczęcie SHA-256 w paśmie lub przechwyci `Module.prototype._compile` w pamięci (`node -e`), nadal może zdjąć warstwę po stronie klienta (~99% wstrzykniętych bajtów). Przechowuj prawdziwe klucze podpisujące i najcenniejsze sekrety na serwerze. W niezależnym badaniu agenta powłoki na BLA v3.6.0 (issue #319, 3 uruchomienia/cel) mediana tokenów wejściowych wzrosła 1.86×–3.58× na 4 celach przechodzących domyślną bramkę wyniku (1.18× na SQLite), a wszystkie 15 zabezpieczonych rekonstrukcji przeszło 12/12 kontroli funkcjonalnych.

Pełne szczegóły: [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [Raport empiryczny REA](../redteam/empirical-rea-validation.md).

<a id="faq"></a>

## FAQ

<details>
<summary><strong>Którzy agenci mogą korzystać z BLA?</strong></summary>

Każdy agent obsługujący lokalne serwery MCP lub przepływy pracy `SKILL.md` (Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Google Antigravity, OpenCode, VS Code i GitHub Copilot CLI). Uruchom `npx bla-agents setup`.

</details>

<details>
<summary><strong>Czy BLA spowalnia moją aplikację lub zmienia jej wynik działania?</strong></summary>

Gorące pętle logiki biznesowej pozostają nietknięte: łamacze budżetów znajdują się za nieprzezroczystymi predykatami $O(1)$ ($7x^2 - 1 \neq y^2 \pmod 7$) i obojętnymi metadanymi, a wszystkie 16 celów benchmarku zachowuje 100% równoważności wejścia/wyjścia. Krótkotrwałe procesy CLI ponoszą jednorazowy koszt uruchomienia/parsowania preambuły (zmierzony iloraz uruchomienia procesu 1.16×–1.32× na fiksturze JS z 21 modułami).

</details>

<details>
<summary><strong>Czy muszę mieć zainstalowane Hopper, Ghidra, IDA lub WABT?</strong></summary>

Nie. Wszystkie 26 osłon formatów są wbudowane bezpośrednio w `bla-agents` i nie mają żadnych zewnętrznych zależności.

</details>

<details>
<summary><strong>Czy BLA przesyła mój kod źródłowy lub pliki binarne gdziekolwiek?</strong></summary>

Nigdy. Wszystkie operacje działają w 100% lokalnie na Twoim komputerze.

</details>

<a id="documentation"></a>

## Dokumentacja

- [Instalacja i konfiguracja agenta](../installation.md)
- [CLI i katalog 31 narzędzi MCP](../cli-and-mcp.md)
- [Macierz obrony technicznej Counter-REA](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [Raport empiryczny REA i Red-Blue](../redteam/empirical-rea-validation.md)
- [Zastrzeżenie](../../DISCLAIMER.md) · [Licencja MIT](../../LICENSE)

## Historia gwiazdek

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) rysuje wzrost gwiazdek GitHub dla [`qybaihe/bla`](https://github.com/qybaihe/bla). Obraz jest cache'owany około doby i nie jest licznikiem co sekundę. Kliknij, aby otworzyć pełną historię.

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="Wykres historii gwiazdek repozytorium qybaihe/bla" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
