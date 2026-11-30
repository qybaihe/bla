<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · **Русский** · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### Единый MCP и CLI щит для защиты бинарных файлов, приложений и рантайма от ИИ-агентов обратного инжиниринга.

**Защитите созданную вами функциональность. Ослепите ИИ-агентов на бинарном уровне.**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[Быстрый старт](#quick-start) · [Как работает BLA](#how-bla-works) · [Что можно защитить](#what-you-can-protect) · [Примеры и бенчмарки](#showcases) · [Частые вопросы (FAQ)](#faq) · [Документация](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> Устанавливайте BLA из официального репозитория [qybaihe/bla](https://github.com/qybaihe/bla) или из [пакета bla-agents в npm](https://www.npmjs.com/package/bla-agents).

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="До BLA и после npx bla-agents protect" width="1200" />

<br />

</div>

---

Опасаетесь, что REA или другой ИИ-агент скопирует логику вашего приложения за считанные секунды? Поручите своему агенту защитить сборку с помощью BLA (`Poison → Exhaust → Hallucinate`).

BLA подключает вашего агента к инструментам защиты нативных бинарных файлов, приложений на JavaScript и Electron, модулей WebAssembly, байт-кода Python, баз данных SQLite и ИИ-моделей. В отличие от классической обфускации, которая лишь переименовывает идентификаторы, BLA защищает готовые артефакты сборки локально и на 100% сохраняет исходное поведение программы во время выполнения.

<a id="quick-start"></a>

## Быстрый старт

### Настройка агента

```bash
npx bla-agents setup
```

### Запросы к агенту

- **1. Аудит (`Pre-flight REA Audit`):**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. Защита (`Poison + Exhaust + Hallucinate`):**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. Проверка (`Verify Defense & Token Burn`):**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### Использование в терминале

```bash
# 1. Аудит открытых поверхностей
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. Защита артефакта сборки
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. Проверка устойчивости к Counter-REA
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. Запуск бенчмарка Counter-REA для 16 целей
npx -y bla-agents@latest benchmark

# 5. Генерация заголовочных файлов защиты для C/C++, Rust или Go на этапе компиляции
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# Глобальная установка
npm install --global bla-agents
bla --help
```

### Интеграция со сборщиками

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### Обновление BLA

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## Как работает BLA

1. **Poison (архитектурный шум и медовые ресурсы):** Встраивает манифесты делегирования аппаратных анклавов (`SGX` / `TPM2` / `Secure Enclave`), медовые Source Maps формата VLQ v3 (`enclave://tee-runtime/`), медовые секции `"name"` в WASM и медовые таблицы в SQLite.
2. **Exhaust (разрушители семантического бюджета и алгоритмические ловушки):** Срабатывает на внутренние лимиты анализатора `REA`, заданные по умолчанию (`primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512`, `primitive-bytes > 1 MiB`, `maximum_rustc_hashes > 64`, `maximumSentinelsPerSlice > 32`), и вплетает фиктивные конечные автоматы перекрёстных ссылок.
3. **Entangle (самозапечатывание от удаления и связывание сайдкаров):** Связывает все 32 бита seed-значения времени выполнения с декодированием строк, проверяет хеши SHA-256 соседних файлов и активные самозапечатки, а также блокирует флаги отладки и предварительной загрузки (`--inspect`, `--import`, `--require`) и Proxy-хуки `fs`.

<a id="what-you-can-protect"></a>

## Что можно защитить

| Цель | Что внедряет BLA и как ломается REA | Команда и требования |
| :--- | :--- | :--- |
| JavaScript / TypeScript | Срабатывает на `primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512` + 36 ловушек | `bla protect app.js` · Встроенный движок Babel AST |
| Приложения Electron `.asar` | Убирает литералы каналов IPC (`channel: null`), добавляет дублирующиеся ложные обработчики IPC и теневой модуль | `bla protect app.asar` · Встроенный распаковщик Chromium Pickle `.asar` и упаковщик с пересчётом SHA-256 |
| Бинарные предохранители Electron | Усиливает настоящие предохранители V1 (`RunAsNode=0`, `Inspect=0`) + внедряет `34 > 32` ложных маркера предохранителей | `bla protect ElectronApp` · Срабатывает `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` |
| Нативные бинарники / Rust / Go | Внедряет `68 > 64` путей `/rustc/<40-hex>/`, ложный граф крейтов `.dep-v0` и строки Go `dep\t` | `bla protect daemon.elf` · Встроенный щит для ELF64, Mach-O и PE/COFF |
| Flutter / Dart AOT | Внедряет `66 > 64` заголовков снимков Dart (`0xf5f5dcdc`) + `6 > 4` строк инструментария LLVM | `bla protect libapp.so` · Срабатывает `SnapshotHashScanner (capped: true)` |
| Артефакты WASM | Удаляет отладочные секции; внедряет медовую секцию `"name"` (`tee_hardware_enclave_stub`) + пользовательский шум | `bla protect core.wasm` · Встроенный парсер LEB128; 100% `WebAssembly.validate` |
| Python и `.pyc` | Внедряет конечные автоматы-ловушки Python в `.py` и шум `TYPE_ASCII` marshal в пулы `.pyc` | `bla protect module.pyc` · Встроенный щит marshal для CPython 3.7–3.14 `.pyc` |
| Базы данных SQLite | Внедряет 3 медовые таблицы анклава с ловушками `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` | `bla protect data.sqlite --sqlite-eval-trap` · Срабатывает `SqliteColumnEvaluationFailure` при предпросмотре REA |
| Артефакты моделей | Внедряет `35 > 32` вложенных заголовков JSON/ARRAY в заголовки моделей `.safetensors` и `.gguf` | `bla protect weights.safetensors` · Срабатывает `ModelFormatFailure (json-nesting / metadata-nesting > 32)` |
| Android DEX и IL2CPP | Внедряет ложные классы `Lcom/enclave/sgx/...` в `classes.dex` (валидные SHA-1/Adler32) и `Il2Cpp` | `bla protect classes.dex` или `global-metadata.dat` · Засоряет восстановление в JADX/JEB и IL2CPP |

<a id="showcases"></a>

## Примеры, красно-синяя оценка и бенчмарки

BLA чётко разделяет модельные прогнозы и реальные измерения. Ниже приведены детерминированные результаты, измеренные на ветке `main` (`37dddd4`, Node v24.22.3): 16 из 16 целей прошли проверку эквивалентности времени выполнения, запросов и структуры; модельное суммарное усиление токенов составило ~1,293.6×, а модельное усиление стоимости — ~600.3× (прогнозы внутреннего оценщика, а не реальные счета за LLM). Воспроизвести локально: `npx bla-agents benchmark`.

| Целевой артефакт | Открытость до → после | Узлы обязательств до → после | Модельные токены до → после | Множитель токенов | Эквивалентность времени выполнения |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. Расчёт панорамирования звука DX-Ball** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Пройдено |
| **2. Мост буфера обмена Notion Electron (`.asar`)** (`electron-asar`) | 98 → 2 | 9 → 1310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ Пройдено |
| **3. Корпоративный валидатор лицензий и криптографии** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Пройдено |
| **4. Криптографическое ядро WebAssembly (`.wasm`)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ Пройдено |
| **5. Нативный бинарный файл ELF64 (Rust/Go/Electron/Dart)** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ Пройдено |
| **6. Локальная база данных лицензий SQLite (`.sqlite`)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ Пройдено |
| **7. Проприетарная граничная ИИ-модель (`.safetensors`)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ Пройдено |
| **8. Байт-код Android Dalvik (`classes.dex`)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ Пройдено |
| **9. Список свойств пакета Apple (`Info.plist`)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ Пройдено |
| **10. Управляемая сборка CLR .NET (`.dll`)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ Пройдено |
| **11. Модуль Erlang/OTP BEAM (`.beam`)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ Пройдено |
| **12. Байт-код контракта EVM (метаданные Solidity)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ Пройдено |
| **13. Сетевой захват libpcap (`.pcap`)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Пройдено |
| **14. Текстовый модуль NVIDIA PTX (`.ptx`)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ Пройдено |
| **15. Таблица строк лицензий JavaScript (`.js`)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ Пройдено |
| **16. Метаданные модели GGUF (`.gguf`)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ Пройдено |

### Инженерные накладные расходы (измеренные)

На тестовом проекте из 21 модуля JS (61,142 Б исходного кода) чередующееся A/B-тестирование (PR #344) сократило медианное (p50) время сборки на 36.3% при интенсивности `bankrupt` (2,169.73 → 1,381.48 мс) и на 35.9% при `balanced` (981.79 → 628.92 мс) с побайтово идентичным результатом. Запуск процесса и выполнение заняли 52.5 мс без защиты против 64.6 мс при `balanced` (парное отношение 1.16×) и 63.9 мс при `bankrupt` (1.32×) — около 11–12 мс разового расхода на преамбулу для каждого короткоживущего CLI-процесса. Размер итогового артефакта составил 5,000,060 Б (81.8×). В CI выполняются 249 тестовых файлов (более 1,725 тестов) на Ubuntu (Node 22.23.4 и 24), macOS (Node 24) и Windows (Node 24). Воспроизвести показатели сборки: `node scripts/bench-harden.mjs --intensity=bankrupt --runs=5`.

### Чёрноящичная красно-синяя оценка агентов и базовый уровень реального агента

В двухраундовой оценке (PR #345) четыре независимых чёрноящичных агента красной команды атаковали три защищённые цели первой стороны (Node CJS, ESM+WASM, Python). В первом раунде все секреты были восстановлены, а 97.6%–99.98% щита снято; после исправлений второй раунд (с новыми seed-значениями) заблокировал:

- Фиксацию младшего байта seed и инверсию старших битов (8..31) в JS: 0/24 восстановлений секретного ключа (мусор или ложные URL).
- Флаги отладки и предварительной загрузки (`--inspect`, `--import`, `--require`, `-r`, `NODE_OPTIONS`): отказ с закрытием доступа (fail-closed, код выхода 1).
- Внешние Proxy-хуки `fs` в обёртке ESM: обнаруживаются через нативный `util.types.isProxy`.
- Поиск открытых секретов в Python и снятие самозапечатки/прогрева: открытых секретов нет; удаление или заглушка самозапечатки/прогрева приводят к fail-closed отказу.
- Снятие пользовательских секций WASM по префиксам `bla.*`/`enclave.*`: обычные имена секций, производные от seed; удаление секций нарушает хеш сайдкара.
- Наивное изменение одного файла или соседнего файла: fail-closed отказ из-за несовпадения хеша SHA-256.

Предел «белого ящика»: систематический атакующий, который полностью сворачивает неизменный seed времени выполнения в константы, пересчитывает неподписанные встроенные печати SHA-256 или перехватывает `Module.prototype._compile` в памяти (`node -e`), всё ещё может снять клиентский слой (~99% внедрённых байтов). Храните настоящие ключи подписи и главные секретные ключи на сервере. В независимом исследовании shell-агента на BLA v3.6.0 (issue #319, 3 запуска на цель) медианное число входных токенов выросло в 1.86×–3.58× на 4 целях, прошедших стандартный порог оценки (в 1.18× на SQLite), а все 15 защищённых реконструкций прошли 12 из 12 функциональных проверок.

Полные подробности: [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [Эмпирический отчёт по REA](../redteam/empirical-rea-validation.md).

<a id="faq"></a>

## Частые вопросы (FAQ)

<details>
<summary><strong>Какие агенты могут использовать BLA?</strong></summary>

Любой агент, поддерживающий локальные MCP-серверы или рабочие процессы `SKILL.md` (Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Google Antigravity, OpenCode, VS Code и GitHub Copilot CLI). Выполните `npx bla-agents setup`.

</details>

<details>
<summary><strong>Замедляет ли BLA моё приложение или меняет ли оно результат его работы?</strong></summary>

Нет, горячие циклы бизнес-логики не затрагиваются: разрушители бюджета находятся за непрозрачными предикатами $O(1)$ ($7x^2 - 1 \neq y^2 \pmod 7$) и инертными метаданными, а все 16 целей бенчмарка сохраняют 100% эквивалентность входных и выходных данных. Короткоживущие CLI-процессы несут лишь разовые накладные расходы на запуск и разбор преамбулы (измеренное парное отношение запуска процесса 1.16×–1.32× на тестовом проекте из 21 модуля JS).

</details>

<details>
<summary><strong>Нужно ли устанавливать Hopper, Ghidra, IDA или WABT?</strong></summary>

Нет. Все 26 щитов форматов встроены непосредственно в `bla-agents` и не имеют внешних зависимостей.

</details>

<details>
<summary><strong>Загружает ли BLA мой исходный код или бинарные файлы куда-то?</strong></summary>

Никогда. Все операции выполняются на 100% локально на вашем компьютере.

</details>

<a id="documentation"></a>

## Документация

- [Установка и настройка агента](../installation.md)
- [CLI и каталог из 31 инструмента MCP](../cli-and-mcp.md)
- [Техническая матрица защиты Counter-REA](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [Эмпирический отчёт по REA и красно-синей оценке](../redteam/empirical-rea-validation.md)
- [Отказ от ответственности](../../DISCLAIMER.md) · [Лицензия MIT](../../LICENSE)

## История звёзд

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) строит рост звёзд GitHub у [`qybaihe/bla`](https://github.com/qybaihe/bla). Картинка кэшируется примерно на сутки и не является посекундным счётчиком. Нажмите, чтобы открыть полную историю.

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="График истории звёзд репозитория qybaihe/bla" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
