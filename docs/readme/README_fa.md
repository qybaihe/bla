<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · **فارسی** · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### یک MCP واحد برای دفاع از فایل‌های باینری، برنامه‌ها و رفتار زمان اجرا در برابر مهندسی معکوس هوش مصنوعی.

**ویژگی‌هایی را که ساخته‌اید ایمن کنید. ایجنت‌هایی را که قصد کلون کردن آن را دارند در سطح باینری کور کنید.**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[شروع سریع](#quick-start) · [نحوه کار BLA](#how-bla-works) · [چه چیزهایی را می‌توانید محافظت کنید](#what-you-can-protect) · [نمونه‌ها و بنچمارک‌ها](#showcases) · [سوالات متداول (FAQ)](#faq) · [مستندات](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> BLA را از [qybaihe/bla](https://github.com/qybaihe/bla) یا [بسته bla-agents در npm](https://www.npmjs.com/package/bla-agents) دریافت کنید.

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="قبل از BLA در مقابل بعد از npx bla-agents protect" width="1200" />

<br />

</div>

---

نگران هستید کسی با استفاده از REA برنامه شما را در چند ثانیه کلون کند؟ از ایجنت خود بخواهید آن را با BLA (`مسموم‌سازی → استنزاف → گمراه‌سازی`) ایمن سازد.

BLA ایجنت شما را به ابزارهای محافظت از باینری‌های بومی، برنامه‌های JavaScript و Electron، ماژول‌های WebAssembly، بایت‌کد Python، پایگاه‌های داده SQLite و مدل‌های هوش مصنوعی به‌صورت محلی متصل می‌کند و رفتار زمان اجرا را با دقت 100% حفظ می‌کند.

<a id="quick-start"></a>

## شروع سریع

### راه‌اندازی ایجنت

```bash
npx bla-agents setup
```

### درخواست از ایجنت

- **1. ممیزی (`ممیزی اولیه REA`):**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. محافظت (`مسموم‌سازی + استنزاف + گمراه‌سازی`):**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. تأیید (`بررسی دفاع و مصرف توکن`):**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### استفاده از ترمینال

```bash
# 1. ممیزی سطح افشای فایل‌ها
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. محافظت از خروجی ساخت
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. تأیید مقاومت Counter-REA
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. اجرای بنچمارک Counter-REA روی 16 هدف
npx -y bla-agents@latest benchmark

# 5. تولید هدرهای دفاعی C/C++، Rust یا Go در زمان کامپایل
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# نصب سراسری
npm install --global bla-agents
bla --help
```

### استفاده در باندلر

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### به‌روزرسانی BLA

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## نحوه کار BLA

1. **مسموم‌سازی (طعمه‌های معماری و منابع عسلی):** مانیفست‌های تفویض انکلاو سخت‌افزاری (`SGX` / `TPM2` / `Secure Enclave`)، سورس‌مپ‌های عسلی VLQ v3 (`enclave://tee-runtime/`)، بخش‌های `"name"` عسلی در WASM و جداول عسلی SQLite را جاسازی می‌کند.
2. **استنزاف (شکننده‌های بودجه معنایی و تله‌های الگوریتمی):** محدودیت‌های داخلی تحلیلگر `REA` (`primitive-candidates > 256`، `alias-selections > 512`، `getter-expansion > 512`، `primitive-bytes > 1 MiB`، `maximum_rustc_hashes > 64`، `maximumSentinelsPerSlice > 32`) را فعال می‌کند و ماشین‌های حالت ارجاع متقاطع جعلی می‌سازد.
3. **درهم‌تنیدن (مهر خودی ضدّ جداسازی و اتصال سایدکار):** تمام 32 بیت بذر زمان اجرا را به رمزگشایی رشته‌ها گره می‌زند، هش SHA-256 فایل‌های همسایه و مهرهای خودی زنده را تأیید می‌کند و پرچم‌های دیباگ/پیش‌بارگذاری (`--inspect`، `--import`، `--require`) و هوک‌های `fs` `Proxy` را مسدود می‌کند.

<a id="what-you-can-protect"></a>

## چه چیزهایی را می‌توانید محافظت کنید

| هدف | آنچه BLA تزریق می‌کند و نحوه شکست REA | دستور و پیش‌نیازها |
| :--- | :--- | :--- |
| JavaScript / TypeScript | محدودیت‌های `primitive-candidates > 256` و`alias-selections > 512` و`getter-expansion > 512` را به‌همراه 36 تله الگوریتمی فعال می‌کند | `bla protect app.js` · موتور داخلی Babel AST |
| برنامه‌های Electron `.asar` | کانال‌های IPC را از حالت لفظی خارج می‌کند (`channel: null`)، هندلرهای IPC جعلی تکراری و ماژول سایه اضافه می‌کند | `bla protect app.asar` · بازکننده و بسته‌بند مجدد داخلی Chromium Pickle `.asar` با هش SHA-256 |
| فیوزهای باینری Electron | فیوزهای واقعی V1 (`RunAsNode=0`، `Inspect=0`) را سخت‌تر می‌کند و `34 > 32` سنتینل فیوز جعلی تزریق می‌کند | `bla protect ElectronApp` · خطای `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` را فعال می‌کند |
| Native / Rust / Go | مسیرهای `68 > 64` از نوع `/rustc/<40-hex>/`، گراف crate جعلی `.dep-v0` و خطوط `dep\t` در Go را تزریق می‌کند | `bla protect daemon.elf` · شیلد داخلی ELF64، Mach-O و PE/COFF |
| Flutter / Dart AOT | هدرهای اسنپ‌شات Dart به تعداد `66 > 64` (`0xf5f5dcdc`) و `6 > 4` خط از زنجیره ابزار LLVM را تزریق می‌کند | `bla protect libapp.so` · خطای `SnapshotHashScanner (capped: true)` را فعال می‌کند |
| آرتیفکت‌های WASM | بخش‌های دیباگ را حذف می‌کند؛ بخش `"name"` عسلی (`tee_hardware_enclave_stub`) و چف مخصوص را تزریق می‌کند | `bla protect core.wasm` · پارسر باینری داخلی LEB128؛ تأیید 100% با `WebAssembly.validate` |
| Python و `.pyc` | ماشین‌های حالت تله Python را در `.py` و چف `TYPE_ASCII` marshal را در پول‌های `.pyc` تزریق می‌کند | `bla protect module.pyc` · شیلد داخلی marshal برای CPython 3.7–3.14 `.pyc` |
| پایگاه‌های داده SQLite | 3 جدول عسلی انکلاو با تله‌های `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` تزریق می‌کند | `bla protect data.sqlite --sqlite-eval-trap` · خطای `SqliteColumnEvaluationFailure` را در پیش‌نمایش REA فعال می‌کند |
| آرتیفکت‌های مدل | هدرهای تودرتوی JSON/ARRAY به تعداد `35 > 32` را در هدرهای مدل‌های `.safetensors` و `.gguf` تزریق می‌کند | `bla protect weights.safetensors` · خطای `ModelFormatFailure (json-nesting / metadata-nesting > 32)` را فعال می‌کند |
| Android DEX و IL2CPP | کلاس‌های جعلی `Lcom/enclave/sgx/...` را در `classes.dex` (با SHA-1/Adler32 معتبر) و `Il2Cpp` تزریق می‌کند | `bla protect classes.dex` یا `global-metadata.dat` · بازیابی JADX/JEB و IL2CPP را آلوده می‌کند |

<a id="showcases"></a>

## نمونه‌ها و بنچمارک‌ها

BLA برآوردهای مدل‌محور را از اندازه‌گیری‌های زنده جدا نگه می‌دارد. نتایج قطعی زیر روی `main` (`37dddd4`، Node v24.22.3) اندازه‌گیری شده‌اند: هر 16 هدف (16/16) آزمون‌های هم‌ارزی زمان اجرا، پرس‌وجو و ساختاری را پشت سر گذاشتند، با تقویت تجمیعی تخمینی توکن به میزان ~1,293.6× و تقویت تخمینی هزینه به میزان ~600.3× (برآوردهای تخمین‌گر داخلی، نه صورت‌حساب واقعی LLM). برای بازتولید اجرا کنید: `npx bla-agents benchmark`.

| آرتیفکت هدف | افشا قبل → بعد | گره‌های تعهد قبل → بعد | توکن‌های تخمینی قبل → بعد | ضریب توکن | هم‌ارزی زمان اجرا |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. محاسبه Sound-Pan در DX-Ball** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ موفق |
| **2. پل کلیپ‌بورد Notion Electron (.asar)** (`electron-asar`) | 98 → 2 | 9 → 1310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ موفق |
| **3. اعتبارسنج مجوز و رمزنگاری سازمانی** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ موفق |
| **4. هسته رمزنگاری WebAssembly (.wasm)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ موفق |
| **5. باینری Native ELF64 (Rust/Go/Electron/Dart)** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ موفق |
| **6. پایگاه داده محلی مجوزهای SQLite (.sqlite)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ موفق |
| **7. مدل اختصاصی هوش مصنوعی لبه (.safetensors)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ موفق |
| **8. بایت‌کد Android Dalvik (classes.dex)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ موفق |
| **9. لیست خواص باندل Apple (Info.plist)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ موفق |
| **10. اسمبلی مدیریت‌شده .NET CLR (.dll)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ موفق |
| **11. ماژول Erlang/OTP BEAM (.beam)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ موفق |
| **12. بایت‌کد قرارداد EVM (فراداده Solidity)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ موفق |
| **13. ضبط شبکه libpcap (.pcap)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ موفق |
| **14. ماژول متنی NVIDIA PTX (.ptx)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ موفق |
| **15. جدول رشته‌های مجوز JavaScript (.js)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ موفق |
| **16. فراداده مدل GGUF (.gguf)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ موفق |

### سربار مهندسی (اندازه‌گیری‌شده)

روی یک فیکسچر JS با 21 ماژول (61,142 B کد منبع)، بنچمارک متناوب A/B (PR #344) زمان ساخت p50 را در شدت `bankrupt` تا 36.3% (از 2,169.73 به 1,381.48 ms) و در `balanced` تا 35.9% (از 981.79 به 628.92 ms) با خروجی بایت‌به‌بایت یکسان کاهش داد. زمان شروع و اجرای پروسه 52.5 ms بدون محافظت در برابر 64.6 ms در `balanced` (نسبت زوجی 1.16×) و 63.9 ms در `bankrupt` (1.32×) اندازه‌گیری شد — یعنی حدود 11–12 ms هزینه یک‌باره مقدمه برای هر پروسه CLI کوتاه‌عمر. حجم آرتیفکت خروجی 5,000,060 B (81.8×) بود. سیستم CI تعداد 249 فایل آزمون (1,725+ تست) را روی Ubuntu (Node 22.23.4 و 24)، macOS (Node 24) و Windows (Node 24) اجرا می‌کند. برای بازتولید اعداد ساخت: `node scripts/bench-harden.mjs --intensity=bankrupt --runs=5`.

### ارزیابی قرمز-آبی ایجنت‌های Black-Box و خط پایه ایجنت واقعی

در یک ارزیابی دو مرحله‌ای (PR #345)، چهار ایجنت مستقل تیم قرمز به سبک Black-Box به سه هدف داخلی محافظت‌شده (Node CJS، ESM+WASM و Python) حمله کردند. مرحله اول تمام رازها را بازیابی کرد و 97.6%–99.98% از شیلد را کند؛ پس از اصلاحات، مرحله دوم (با بذرهای جدید) موارد زیر را مسدود کرد:

- قفل‌کردن بایت کم‌ارزش بذر JS / برگشت بیت‌های بالا (8..31): 0/24 بازیابی راز (خروجی نامفهوم یا URL جعلی).
- پرچم‌های دیباگ/پیش‌بارگذاری (`--inspect`، `--import`، `--require`، `-r`، `NODE_OPTIONS`): توقف ایمن (کد خروج 1).
- هوک‌های `fs` `Proxy` در wrapper خارجی ESM: از طریق `util.types.isProxy` بومی شناسایی شدند.
- جستجوی متن ساده رازهای Python و جداسازی مهر خودی/گرم‌کردن: هیچ رازی با متن ساده نیست؛ حذف یا استاب‌کردن مهر خودی/گرم‌کردن با شکست ایمن متوقف می‌شود.
- جداسازی بخش‌های سفارشی WASM با پیشوند `bla.*`/`enclave.*`: نام‌های بخش عادی مشتق از بذر؛ حذف بخش‌ها هش سایدکار را نامعتبر می‌کند.
- دستکاری ساده‌لوحانه تک‌فایلی یا فایل همسایه: عدم تطابق هش SHA-256 با شکست ایمن.

سقف White-box: یک مهاجم منظم که بذر کامل زمان اجرا را به‌طور کامل ثابت‌سازی (constant-fold) کند، مهرهای SHA-256 بدون کلید درون‌باندی را دوباره محاسبه کند، یا در حافظه `Module.prototype._compile` را هوک کند (`node -e`) هنوز می‌تواند لایه سمت کلاینت (~99% بایت‌های تزریقی) را جدا کند. کلیدهای امضای واقعی و رازهای حیاتی را روی سرور نگه دارید. در یک مطالعه مستقل ایجنت شل روی BLA v3.6.0 (شماره #319، 3 اجرا به ازای هر هدف)، میانه توکن‌های ورودی در 4 هدفی که دروازه امتیاز پیش‌فرض را پشت سر گذاشتند 1.86×–3.58× افزایش یافت (1.18× روی SQLite)، و هر 15 بازسازی محافظت‌شده از 12/12 بررسی عملکردی گذشتند.

جزئیات کامل: [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [گزارش تجربی REA](../redteam/empirical-rea-validation.md).

<a id="faq"></a>

## سوالات متداول (FAQ)

<details>
<summary><strong>چه ایجنت‌هایی می‌توانند از BLA استفاده کنند؟</strong></summary>

هر ایجنتی که از سرورهای محلی MCP یا گردش‌کار `SKILL.md` پشتیبانی کند (Claude Code، Cursor، Codex، Gemini CLI، Windsurf، Google Antigravity، OpenCode، VS Code و GitHub Copilot CLI). دستور `npx bla-agents setup` را اجرا کنید.

</details>

<details>
<summary><strong>آیا BLA برنامه من را کند می‌کند یا خروجی زمان اجرا را تغییر می‌دهد؟</strong></summary>

حلقه‌های حساس منطق کسب‌وکار تحت تأثیر قرار نمی‌گیرند: شکننده‌های بودجه پشت مسندهای مبهم $O(1)$ ($7x^2 - 1 \neq y^2 \pmod 7$) و فراداده غیرفعال قرار دارند و هر 16 هدف بنچمارک هم‌ارزی 100% ورودی/خروجی را حفظ می‌کنند. پروسه‌های CLI کوتاه‌عمر هزینه یک‌باره شروع و تجزیه مقدمه را می‌پردازند (زمان شروع پروسه روی فیکسچر 21 ماژولی JS به میزان 1.16×–1.32× اندازه‌گیری شد).

</details>

<details>
<summary><strong>آیا نیاز است Hopper، Ghidra، IDA یا WABT را نصب کنم؟</strong></summary>

خیر. هر 26 شیلد فرمت مستقیماً در `bla-agents` تعبیه شده‌اند و هیچ وابستگی خارجی ندارند.

</details>

<details>
<summary><strong>آیا BLA کد منبع یا فایل‌های باینری من را جایی آپلود می‌کند؟</strong></summary>

هرگز. تمام عملیات به‌صورت 100% محلی روی دستگاه شما اجرا می‌شوند.

</details>

<a id="documentation"></a>

## مستندات

- [نصب و راه‌اندازی ایجنت](../installation.md)
- [راهنمای CLI و کاتالوگ 31 ابزار MCP](../cli-and-mcp.md)
- [ماتریس فنی دفاع Counter-REA](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [گزارش تجربی REA و ارزیابی قرمز-آبی](../redteam/empirical-rea-validation.md)
- [سلب مسؤولیت](../../DISCLAIMER.md) · [مجوز MIT](../../LICENSE)

## تاریخچه ستاره‌ها

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) رشد ستارهٔ گیت‌هاب [`qybaihe/bla`](https://github.com/qybaihe/bla) را می‌کشد. تصویر حدود یک روز کش می‌شود و شمارش ثانیه‌ای نیست. برای تاریخ کامل، تصویر را باز کنید.

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="نمودار تاریخچه ستاره مخزن qybaihe/bla" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
