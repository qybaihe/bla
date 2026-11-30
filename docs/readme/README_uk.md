<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · **Українська** · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### Єдиний MCP для захисту бінарних файлів, застосунків та поведінки під час виконання від ШІ-реверс-інжинірингу.

**Захистіть створені вами функції. Засліпіть агентів, що намагаються їх скопіювати, на бінарному рівні.**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[Швидкий старт](#quick-start) · [Як працює BLA](#how-bla-works) · [Що можна захистити](#what-you-can-protect) · [Приклади та бенчмарки](#showcases) · [Часті запитання (FAQ)](#faq) · [Документація](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> Встановлюйте BLA з офіційного репозиторію [qybaihe/bla](https://github.com/qybaihe/bla) або з [пакета bla-agents у npm](https://www.npmjs.com/package/bla-agents).

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="До BLA та після npx bla-agents protect" width="1200" />

<br />

</div>

---

Хвилюєтеся, що хтось використає REA або іншого ШІ-агента, щоб скопіювати логіку вашої програми за лічені секунди? Доручте своєму агенту захистити збірку за допомогою BLA (`Poison → Exhaust → Hallucinate`).

BLA підключає вашого агента до інструментів захисту нативних бінарних файлів, застосунків на JavaScript та Electron, модулів WebAssembly, байт-коду Python, баз даних SQLite та ШІ-моделей. На відміну від класичної обфускації, яка лише перейменовує ідентифікатори, BLA захищає готові артефакти збірки локально й на 100% зберігає початкову поведінку програми під час виконання.

<a id="quick-start"></a>

## Швидкий старт

### Налаштуйте свого агента

```bash
npx bla-agents setup
```

### Запитайте свого агента

- **1. Аудит (`Pre-flight REA Audit`):**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. Захист (`Poison + Exhaust + Hallucinate`):**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. Перевірка (`Verify Defense & Token Burn`):**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### Використання термінала

```bash
# 1. Аудит відкритих поверхонь
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. Захист артефакту збірки
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. Перевірка стійкості до Counter-REA
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. Запуск бенчмарку Counter-REA для 16 цілей
npx -y bla-agents@latest benchmark

# 5. Генерація заголовкових файлів захисту для C/C++, Rust або Go під час компіляції
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# Глобальне встановлення
npm install --global bla-agents
bla --help
```

### Інтеграція з бандлером

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### Оновлення BLA

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## Як працює BLA

1. **Poison (архітектурний шум і медові ресурси):** Вбудовує маніфести делегування апаратних анклавів (`SGX` / `TPM2` / `Secure Enclave`), медові Source Maps формату VLQ v3 (`enclave://tee-runtime/`), медові секції `"name"` у WASM та медові таблиці в SQLite.
2. **Exhaust (руйнівники семантичного бюджету та алгоритмічні пастки):** Спрацьовує на внутрішні обмеження аналізатора `REA`, задані типовими значеннями (`primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512`, `primitive-bytes > 1 MiB`, `maximum_rustc_hashes > 64`, `maximumSentinelsPerSlice > 32`), і вплітає фіктивні скінченні автомати перехресних посилань.
3. **Entangle (самозапечатування від видалення та зв'язування сайдкарів):** Пов'язує всі 32 біти seed-значення часу виконання з декодуванням рядків, перевіряє хеші SHA-256 сусідніх файлів та активні самозапечатки, а також блокує прапорці налагодження та попереднього завантаження (`--inspect`, `--import`, `--require`) і Proxy-хуки `fs`.

<a id="what-you-can-protect"></a>

## Що можна захистити

| Ціль | Що впроваджує BLA і як ламається REA | Команда та вимоги |
| :--- | :--- | :--- |
| JavaScript / TypeScript | Спрацьовує на `primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512` + 36 пасток | `bla protect app.js` · Вбудований рушій Babel AST |
| Застосунки Electron `.asar` | Прибирає літерали каналів IPC (`channel: null`), додає дублікати фіктивних обробників IPC і тіньовий модуль | `bla protect app.asar` · Вбудований розпакувальник Chromium Pickle `.asar` та пакувальник із перерахунком SHA-256 |
| Бінарні запобіжники Electron | Зміцнює справжні запобіжники V1 (`RunAsNode=0`, `Inspect=0`) + впроваджує `34 > 32` фіктивних маркерів запобіжників | `bla protect ElectronApp` · Спрацьовує `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` |
| Нативні бінарники / Rust / Go | Впроваджує `68 > 64` шляхів `/rustc/<40-hex>/`, фіктивний граф крейтів `.dep-v0` і рядки Go `dep\t` | `bla protect daemon.elf` · Вбудований щит для ELF64, Mach-O та PE/COFF |
| Flutter / Dart AOT | Впроваджує `66 > 64` заголовків знімків Dart (`0xf5f5dcdc`) + `6 > 4` рядків інструментарію LLVM | `bla protect libapp.so` · Спрацьовує `SnapshotHashScanner (capped: true)` |
| Артефакти WASM | Видаляє секції налагодження; впроваджує медову секцію `"name"` (`tee_hardware_enclave_stub`) + користувацький шум | `bla protect core.wasm` · Вбудований парсер LEB128; 100% `WebAssembly.validate` |
| Python і `.pyc` | Впроваджує скінченні автомати-пастки Python у `.py` та шум `TYPE_ASCII` marshal у пули `.pyc` | `bla protect module.pyc` · Вбудований щит marshal для CPython 3.7–3.14 `.pyc` |
| Бази даних SQLite | Впроваджує 3 медові таблиці анклава з пастками `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` | `bla protect data.sqlite --sqlite-eval-trap` · Спрацьовує `SqliteColumnEvaluationFailure` під час попереднього перегляду REA |
| Артефакти моделей | Впроваджує `35 > 32` вкладених заголовків JSON/ARRAY у заголовки моделей `.safetensors` і `.gguf` | `bla protect weights.safetensors` · Спрацьовує `ModelFormatFailure (json-nesting / metadata-nesting > 32)` |
| Android DEX та IL2CPP | Впроваджує фіктивні класи `Lcom/enclave/sgx/...` у `classes.dex` (валідні SHA-1/Adler32) та `Il2Cpp` | `bla protect classes.dex` або `global-metadata.dat` · Засмічує відновлення в JADX/JEB та IL2CPP |

<a id="showcases"></a>

## Приклади, червоно-синя оцінка та бенчмарки

BLA чітко розділяє модельні прогнози та реальні вимірювання. Нижче наведено детерміновані результати, виміряні на гілці `main` (`37dddd4`, Node v24.22.3): 16 із 16 цілей пройшли перевірку еквівалентності часу виконання, запитів і структури; модельне сумарне підсилення токенів становило ~1,293.6×, а модельне підсилення вартості — ~600.3× (прогнози внутрішнього оцінювача, а не реальні рахунки за LLM). Відтворити локально: `npx bla-agents benchmark`.

| Цільовий артефакт | Відкритість до → після | Вузли зобов'язань до → після | Модельні токени до → після | Множник токенів | Еквівалентність часу виконання |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. Розрахунок панорамування звуку DX-Ball** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Пройдено |
| **2. Міст буфера обміну Notion Electron (`.asar`)** (`electron-asar`) | 98 → 2 | 9 → 1310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ Пройдено |
| **3. Корпоративний валідатор ліцензій і криптографії** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Пройдено |
| **4. Криптографічне ядро WebAssembly (`.wasm`)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ Пройдено |
| **5. Нативний бінарний файл ELF64 (Rust/Go/Electron/Dart)** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ Пройдено |
| **6. Локальна база даних ліцензій SQLite (`.sqlite`)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ Пройдено |
| **7. Пропрієтарна гранична ШІ-модель (`.safetensors`)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ Пройдено |
| **8. Байт-код Android Dalvik (`classes.dex`)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ Пройдено |
| **9. Список властивостей пакета Apple (`Info.plist`)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ Пройдено |
| **10. Керована збірка CLR .NET (`.dll`)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ Пройдено |
| **11. Модуль Erlang/OTP BEAM (`.beam`)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ Пройдено |
| **12. Байт-код контракту EVM (метадані Solidity)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ Пройдено |
| **13. Мережевий захват libpcap (`.pcap`)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Пройдено |
| **14. Текстовий модуль NVIDIA PTX (`.ptx`)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ Пройдено |
| **15. Таблиця рядків ліцензій JavaScript (`.js`)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ Пройдено |
| **16. Метадані моделі GGUF (`.gguf`)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ Пройдено |

### Інженерні накладні витрати (виміряні)

На тестовому проєкті з 21 модуля JS (61,142 Б вихідного коду) почергове A/B-тестування (PR #344) скоротило медіанний (p50) час збірки на 36.3% за інтенсивності `bankrupt` (2,169.73 → 1,381.48 мс) і на 35.9% за `balanced` (981.79 → 628.92 мс) із побайтово ідентичним результатом. Запуск процесу та виконання зайняли 52.5 мс без захисту проти 64.6 мс за `balanced` (парне відношення 1.16×) і 63.9 мс за `bankrupt` (1.32×) — близько 11–12 мс разової витрати на преамбулу для кожного короткоживучого CLI-процесу. Розмір підсумкового артефакта становив 5,000,060 Б (81.8×). У CI виконуються 249 тестових файлів (понад 1,725 тестів) на Ubuntu (Node 22.23.4 і 24), macOS (Node 24) та Windows (Node 24). Відтворити показники збірки: `node scripts/bench-harden.mjs --intensity=bankrupt --runs=5`.

### Чорноящикова червоно-синя оцінка агентів і базовий рівень реального агента

У двораундовій оцінці (PR #345) чотири незалежні чорноящикові агенти червоної команди атакували три захищені цілі першої сторони (Node CJS, ESM+WASM, Python). У першому раунді всі секрети було відновлено, а 97.6%–99.98% щита знято; після виправлень другий раунд (з новими seed-значеннями) заблокував:

- Фіксацію молодшого байта seed та інверсію старших бітів (8..31) у JS: 0/24 відновлень секретного ключа (сміття або фіктивні URL).
- Прапорці налагодження та попереднього завантаження (`--inspect`, `--import`, `--require`, `-r`, `NODE_OPTIONS`): відмова із закриттям доступу (fail-closed, код виходу 1).
- Зовнішні Proxy-хуки `fs` в обгортці ESM: виявляються через нативний `util.types.isProxy`.
- Пошук відкритих секретів у Python і зняття самозапечатки/прогріву: відкритих секретів немає; видалення або заглушка самозапечатки/прогріву призводять до fail-closed відмови.
- Зняття користувацьких секцій WASM за префіксами `bla.*`/`enclave.*`: звичайні імена секцій, похідні від seed; видалення секцій порушує хеш сайдкара.
- Наївна зміна одного файлу або сусіднього файлу: fail-closed відмова через неспівпадіння хеша SHA-256.

Межа «білого ящика»: систематичний атакувальник, який повністю згортає незмінний seed часу виконання в константи, перераховує непідписані вбудовані печатки SHA-256 або перехоплює `Module.prototype._compile` у пам'яті (`node -e`), усе ще може зняти клієнтський шар (~99% впроваджених байтів). Зберігайте справжні ключі підпису та головні секретні ключі на сервері. У незалежному дослідженні shell-агента на BLA v3.6.0 (issue #319, 3 запуски на ціль) медіанна кількість вхідних токенів зросла у 1.86×–3.58× на 4 цілях, які пройшли типовий поріг оцінки (у 1.18× на SQLite), а всі 15 захищених реконструкцій пройшли 12 із 12 функціональних перевірок.

Повні подробиці: [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [Емпіричний звіт щодо REA](../redteam/empirical-rea-validation.md).

<a id="faq"></a>

## Часті запитання (FAQ)

<details>
<summary><strong>Які агенти можуть використовувати BLA?</strong></summary>

Будь-який агент, що підтримує локальні MCP-сервери або робочі процеси `SKILL.md` (Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Google Antigravity, OpenCode, VS Code і GitHub Copilot CLI). Виконайте `npx bla-agents setup`.

</details>

<details>
<summary><strong>Чи сповільнює BLA мій застосунок або змінює результат його роботи?</strong></summary>

Ні, гарячі цикли бізнес-логіки не зачіпаються: руйнівники бюджету розташовані за непрозорими предикатами $O(1)$ ($7x^2 - 1 \neq y^2 \pmod 7$) та інертними метаданими, а всі 16 цілей бенчмарку зберігають 100% еквівалентність вхідних і вихідних даних. Короткоживучі CLI-процеси мають лише разові накладні витрати на запуск і розбір преамбули (виміряне парне відношення запуску процесу 1.16×–1.32× на тестовому проєкті з 21 модуля JS).

</details>

<details>
<summary><strong>Чи потрібно встановлювати Hopper, Ghidra, IDA або WABT?</strong></summary>

Ні. Усі 26 щитів форматів вбудовані безпосередньо в `bla-agents` і не мають зовнішніх залежностей.

</details>

<details>
<summary><strong>Чи завантажує BLA мій вихідний код або бінарні файли кудись?</strong></summary>

Ніколи. Усі операції виконуються на 100% локально на вашому комп'ютері.

</details>

<a id="documentation"></a>

## Документація

- [Встановлення та налаштування агента](../installation.md)
- [CLI та каталог із 31 інструмента MCP](../cli-and-mcp.md)
- [Технічна матриця захисту Counter-REA](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [Емпіричний звіт щодо REA та червоно-синьої оцінки](../redteam/empirical-rea-validation.md)
- [Відмова від відповідальності](../../DISCLAIMER.md) · [Ліцензія MIT](../../LICENSE)

## Історія зірок

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) малює зростання зірок GitHub для [`qybaihe/bla`](https://github.com/qybaihe/bla). Зображення кешується приблизно на добу і не є щосекундним лічильником. Натисніть, щоб відкрити повну історію.

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="Графік історії зірок репозиторію qybaihe/bla" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
