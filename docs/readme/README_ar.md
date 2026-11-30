<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · **العربية** · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### خادم MCP واحد لحماية الملفات الثنائية والتطبيقات وسلوك وقت التشغيل ضد الهندسة العكسية بالذكاء الاصطناعي.

**احمِ الميزات التي بنيتها. أعمِ وكلاء الذكاء الاصطناعي الذين يحاولون استنساخها حتى المستوى الثنائي.**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[البدء السريع](#quick-start) · [كيف يعمل BLA](#how-bla-works) · [ما يمكنك حمايته](#what-you-can-protect) · [دراسات الحالة والاختبارات](#showcases) · [الأسئلة الشائعة (FAQ)](#faq) · [التوثيق](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> احصل على BLA من [qybaihe/bla](https://github.com/qybaihe/bla) أو من [حزمة bla-agents على npm](https://www.npmjs.com/package/bla-agents).

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="قبل BLA مقابل بعد npx bla-agents protect" width="1200" />

<br />

</div>

---

هل تقلق من استخدام REA لاستنساخ تطبيقك في ثوانٍ؟ اطلب من وكيلك تحصينه باستخدام BLA (`التسميم → الإنهاك → الخداع`).

يربط BLA وكيلك بأدوات حماية الملفات الثنائية الأصلية وتطبيقات JavaScript وElectron وWebAssembly وبايت كود Python وقواعد بيانات SQLite ونماذج الذكاء الاصطناعي محلياً، مع الحفاظ على سلوك وقت التشغيل بنسبة 100%.

<a id="quick-start"></a>

## البدء السريع

### إعداد الوكيل

```bash
npx bla-agents setup
```

### اطلب من وكيلك

- **1. التدقيق (`تدقيق أولي لـ REA`):**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. الحماية (`تسميم + إنهاك + خداع`):**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. التحقق (`التحقق من الدفاع واستهلاك الرموز`):**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### استخدام الطرفية

```bash
# 1. تدقيق مدى انكشاف الملفات
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. حماية ملف الإخراج
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. التحقق من مقاومة Counter-REA
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. تشغيل معيار Counter-REA على 16 هدفًا
npx -y bla-agents@latest benchmark

# 5. إصدار ترويسات دفاع C/C++ أو Rust أو Go لوقت الترجمة
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# التثبيت العام
npm install --global bla-agents
bla --help
```

### الاستخدام في أداة الحزم

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### تحديث BLA

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## كيف يعمل BLA

1. **التسميم (الفخاخ المعمارية والطعوم العسلية):** يضمّن ملفات تفويض العزل العتادي (`SGX` / `TPM2` / `Secure Enclave`)، وخرائط المصدر العسلية VLQ v3 (`enclave://tee-runtime/`)، وأقسام `"name"` العسلية في WASM، وجداول SQLite العسلية.
2. **الإنهاك (كسارات الميزانية الدلالية وأشراك الخوارزميات):** يفعّل حدود المحلل الداخلية في `REA` (`primitive-candidates > 256`، `alias-selections > 512`، `getter-expansion > 512`، `primitive-bytes > 1 MiB`، `maximum_rustc_hashes > 64`، `maximumSentinelsPerSlice > 32`) وينسج آلات حالة مرجعية متقاطعة وهمية.
3. **التشابك (الإغلاق الذاتي ضد التجريد وربط الملفات المجاورة):** يربط جميع بتات البذرة العشوائية البالغ عددها 32 بت بفك تشفير السلاسل، ويتحقق من تجزئة SHA-256 للملفات المجاورة والأختام الذاتية الحية، ويحظر أعلام التصحيح والتحميل المسبق (`--inspect`، `--import`، `--require`) وخطافات `fs` `Proxy`.

<a id="what-you-can-protect"></a>

## ما يمكنك حمايته

| الهدف | ما الذي يحقنه BLA وكيف يفشل REA | الأمر والمتطلبات |
| :--- | :--- | :--- |
| JavaScript / TypeScript | يفعّل `primitive-candidates > 256` و`alias-selections > 512` و`getter-expansion > 512` مع 36 شركًا خوارزميًا | `bla protect app.js` · محرك Babel AST مدمج |
| تطبيقات Electron `.asar` | يزيل الصيغ الحرفية لقنوات IPC (`channel: null`)، ويضيف معالجات IPC وهمية مكررة ووحدة ظل | `bla protect app.asar` · أداة مدمجة لفك حزم Chromium Pickle `.asar` وإعادة تعبئتها مع تجزئة SHA-256 |
| فتائل Electron الثنائية | يقوّي فتائل V1 الحقيقية (`RunAsNode=0`، `Inspect=0`) ويحقن `34 > 32` شارة فتيل وهمية | `bla protect ElectronApp` · يفعّل `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` |
| Native / Rust / Go | يحقن `68 > 64` مسار `/rustc/<40-hex>/`، ورسم شجرة حزم `.dep-v0` وهمي، وأسطر `dep\t` في Go | `bla protect daemon.elf` · درع مدمج لصيغ ELF64 وMach-O وPE/COFF |
| Flutter / Dart AOT | يحقن `66 > 64` ترويسة لقطة Dart (`0xf5f5dcdc`) و`6 > 4` أسطر لسلسلة أدوات LLVM | `bla protect libapp.so` · يفعّل `SnapshotHashScanner (capped: true)` |
| ملفات WASM | يزيل أقسام التصحيح؛ ويحقن قسم `"name"` عسليًا (`tee_hardware_enclave_stub`) وحشوًا مخصصًا | `bla protect core.wasm` · محلل ثنائي LEB128 مدمج؛ نجاح 100% في `WebAssembly.validate` |
| Python و`.pyc` | يحقن آلات حالة شرك Python في `.py` وحشو `TYPE_ASCII` marshal في مجمعات `.pyc` | `bla protect module.pyc` · درع marshal مدمج لـ CPython 3.7–3.14 `.pyc` |
| قواعد بيانات SQLite | يحقن 3 جداول عسلية للعزل مع أفخاخ `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` | `bla protect data.sqlite --sqlite-eval-trap` · يفعّل `SqliteColumnEvaluationFailure` عند معاينة REA |
| ملفات النماذج | يحقن `35 > 32` ترويسة JSON/ARRAY متداخلة في ترويسات نماذج `.safetensors` و`.gguf` | `bla protect weights.safetensors` · يفعّل `ModelFormatFailure (json-nesting / metadata-nesting > 32)` |
| Android DEX وIL2CPP | يحقن فئات `Lcom/enclave/sgx/...` وهمية في `classes.dex` (بتجزئة SHA-1/Adler32 صالحة) و`Il2Cpp` | `bla protect classes.dex` أو `global-metadata.dat` · يلوّث استعادة JADX/JEB وIL2CPP |

<a id="showcases"></a>

## دراسات الحالة والاختبارات

يفصل BLA بين الإسقاطات المقدّرة بالنماذج والقياسات الحية. فيما يلي النتائج الحتمية المقاسة على `main` (`37dddd4`، Node v24.22.3): اجتازت 16/16 هدفًا اختبارات التكافؤ في وقت التشغيل والاستعلام والبنية، مع تضخيم إجمالي مقدّر للرموز بنحو ~1,293.6× وتضخيم مقدّر للتكلفة بنحو ~600.3× (إسقاطات من أداة التقدير الداخلية، وليست فواتير فعلية لنماذج اللغة). لإعادة الإنتاج، شغّل: `npx bla-agents benchmark`.

| الهدف | الانكشاف قبل → بعد | عقد الالتزامات قبل → بعد | الرموز المقدّرة قبل → بعد | مضاعف الرموز | تكافؤ وقت التشغيل |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. حساب إزاحة الصوت في DX-Ball** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ ناجح |
| **2. جسر الحافظة في Notion Electron (.asar)** (`electron-asar`) | 98 → 2 | 9 → 1310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ ناجح |
| **3. مدقق الترخيص والتشفير للمؤسسات** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ ناجح |
| **4. نواة التشفير في WebAssembly (.wasm)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ ناجح |
| **5. ملف Native ELF64 الثنائي (Rust/Go/Electron/Dart)** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ ناجح |
| **6. قاعدة بيانات الصلاحيات المحلية SQLite (.sqlite)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ ناجح |
| **7. نموذج الذكاء الاصطناعي الطرفي الخاص (.safetensors)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ ناجح |
| **8. بايت كود Android Dalvik (classes.dex)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ ناجح |
| **9. قائمة خصائص حزمة Apple (Info.plist)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ ناجح |
| **10. تجميعة .NET المُدارة CLR (.dll)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ ناجح |
| **11. وحدة Erlang/OTP BEAM (.beam)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ ناجح |
| **12. بايت كود عقد EVM (بيانات Solidity الوصفية)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ ناجح |
| **13. التقاط شبكة libpcap (.pcap)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ ناجح |
| **14. وحدة نص NVIDIA PTX (.ptx)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ ناجح |
| **15. جدول سلاسل الصلاحيات في JavaScript (.js)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ ناجح |
| **16. البيانات الوصفية لنموذج GGUF (.gguf)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ ناجح |

### الحمل الهندسي (مقاس)

على ملف اختبار JavaScript من 21 وحدة (61,142 B من الشيفرة المصدرية)، قلّلت معايير A/B المتناوبة (PR #344) زمن البناء الوسيط p50 بنسبة 36.3% عند شدة `bankrupt` (من 2,169.73 إلى 1,381.48 ms) وبنسبة 35.9% عند `balanced` (من 981.79 إلى 628.92 ms) مع إخراج متطابق بايتًا ببايت. وقيس بدء تشغيل العملية وتنفيذها بـ 52.5 ms دون حماية مقابل 64.6 ms عند `balanced` (نسبة زوجية 1.16×) و63.9 ms عند `bankrupt` (1.32×) — أي نحو 11–12 ms كلفة أولية لمرة واحدة لكل عملية CLI قصيرة العمر. بلغ حجم ملف الإخراج 5,000,060 B (81.8×). يشغّل CI عدد 249 ملف اختبار (1,725+ اختبار) عبر Ubuntu (Node 22.23.4 و24) وmacOS (Node 24) وWindows (Node 24). لإعادة إنتاج أرقام البناء: `node scripts/bench-harden.mjs --intensity=bankrupt --runs=5`.

### تقييم الفريقين الأحمر والأزرق للوكلاء الصندوقيين (Black-Box) وخط الأساس للوكيل الحقيقي

في تقييم من جولتين (PR #345)، هاجم أربعة وكلاء فريق أحمر مستقلون بنمط الصندوق الأسود ثلاثة أهداف داخلية محصّنة (Node CJS وESM+WASM وPython). استعادت الجولة الأولى جميع الأسرار وقشّرت 97.6%–99.98% من الدرع؛ وبعد الإصلاحات، منعت الجولة الثانية (ببذور جديدة):

- تثبيت البايت المنخفض لبذرة JS / قلب البتات العالية (8..31): 0/24 محاولة لاستعادة الأسرار (مخرجات عشوائية أو روابط وهمية).
- أعلام التصحيح/التحميل المسبق (`--inspect`، `--import`، `--require`، `-r`، `NODE_OPTIONS`): فشل آمن (رمز الخروج 1).
- خطافات `fs` `Proxy` في مغلّف ESM الخارجي: تم اكتشافها عبر `util.types.isProxy` الأصلية.
- البحث عن أسرار Python بنص صريح وتجريد القفل الذاتي/الإحماء: لا توجد أسرار بنص صريح؛ حذف القفل الذاتي أو الإحماء أو الاستعاضة عنهما يؤدي إلى فشل آمن.
- تجريد أقسام WASM المخصصة بالبادئة `bla.*`/`enclave.*`: أسماء أقسام عادية مشتقة من البذرة؛ إزالة الأقسام تفعّل تجزئة الملف المجاور.
- التلاعب الساذج بملف واحد أو ملف مجاور: عدم تطابق تجزئة SHA-256 مع فشل آمن.

حدود الصندوق الأبيض (White-box): لا يزال بإمكان مهاجم منهجي يقوم بالطي الثابت الكامل لبذرة وقت التشغيل السليمة، أو يعيد حساب أختام SHA-256 غير المفتاحية داخل النطاق، أو يعترض `Module.prototype._compile` في الذاكرة (`node -e`) أن يقشّر طبقة العميل (~99% من البايتات المحقونة). احتفظ بمفاتيح التوقيع الحقيقية والأسرار الجوهرية على خادم. في دراسة مستقلة لوكيل طرفية على BLA v3.6.0 (المشكلة #319، 3 تشغيلات لكل هدف)، نما وسيط رموز الإدخال بنسبة 1.86×–3.58× على الأهداف الأربعة التي اجتازت بوابة النتيجة الافتراضية (و1.18× على SQLite)، واجتازت جميع عمليات إعادة البناء المحصّنة البالغ عددها 15 اختبارات وظيفية بنسبة 12/12.

التفاصيل الكاملة: [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [تقرير REA التجريبي](../redteam/empirical-rea-validation.md).

<a id="faq"></a>

## الأسئلة الشائعة (FAQ)

<details>
<summary><strong>أي الوكلاء يمكنهم استخدام BLA؟</strong></summary>

أي وكيل يدعم خوادم MCP المحلية أو سير عمل `SKILL.md` (Claude Code وCursor وCodex وGemini CLI وWindsurf وGoogle Antigravity وOpenCode وVS Code وGitHub Copilot CLI). شغّل `npx bla-agents setup`.

</details>

<details>
<summary><strong>هل يبطئ BLA تطبيقي أو يغيّر مخرجات وقت التشغيل؟</strong></summary>

لا تتأثر الحلقات الساخنة لمنطق العمل: تقع كسارات الميزانية خلف مسندات مبهمة $O(1)$ ($7x^2 - 1 \neq y^2 \pmod 7$) وبيانات وصفية خاملة، ويحافظ جميع الأهداف الـ 16 في المعيار على تكافؤ 100% بين المدخلات والمخرجات. تدفع عمليات CLI قصيرة العمر كلفة أولية لمرة واحدة لبدء التشغيل وتحليل التمهيد (قِيس بدء تشغيل العملية بنسبة 1.16×–1.32× على ملف اختبار JS من 21 وحدة).

</details>

<details>
<summary><strong>هل أحتاج إلى تثبيت Hopper أو Ghidra أو IDA أو WABT؟</strong></summary>

لا. جميع دروع الصيغ الـ 26 مدمجة مباشرة في `bla-agents` دون أي تبعيات خارجية.

</details>

<details>
<summary><strong>هل يرفع BLA شيفرتي المصدرية أو ملفاتي الثنائية إلى أي مكان؟</strong></summary>

أبدًا. تعمل جميع العمليات محلياً بنسبة 100% على جهازك.

</details>

<a id="documentation"></a>

## التوثيق

- [التثبيت وإعداد الوكيل](../installation.md)
- [دليل CLI وكتالوج أدوات MCP الـ 31](../cli-and-mcp.md)
- [مصفوفة الدفاع التقنية Counter-REA](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [تقرير REA التجريبي والفريقين الأحمر والأزرق](../redteam/empirical-rea-validation.md)
- [إخلاء المسؤولية](../../DISCLAIMER.md) · [رخصة MIT](../../LICENSE)

## سجل النجوم

يرسم [Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) نمو نجوم GitHub لمستودع [`qybaihe/bla`](https://github.com/qybaihe/bla). تُخزَّن الصورة نحو يوم وليست عدّادًا كل ثانية. اختر الصورة لفتح السجل الكامل.

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="مخطط سجل نجوم مستودع qybaihe/bla" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
