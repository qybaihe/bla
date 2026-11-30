<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · **Türkçe** · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### İkili dosyaları, uygulamaları ve çalışma zamanı davranışını yapay zeka tersine mühendisliğine karşı koruyan tek MCP kalkanı.

**Geliştirdiğiniz özelliği koruyun. Kopyalamaya çalışan ajanları ikili düzeyde kör edin.**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[Hızlı başlangıç](#quick-start) · [BLA nasıl çalışır](#how-bla-works) · [Neleri koruyabilirsiniz](#what-you-can-protect) · [Vitrin ve Kıyaslamalar](#showcases) · [SSS (FAQ)](#faq) · [Dokümantasyon](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> BLA'yı [qybaihe/bla](https://github.com/qybaihe/bla) deposundan veya [npm'deki bla-agents paketinden](https://www.npmjs.com/package/bla-agents) edinin.

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="BLA öncesi vs npx bla-agents protect sonrası" width="1200" />

<br />

</div>

---

REA veya bir kodlama ajanının uygulamanızı saniyeler içinde kopyalamasından mı endişeleniyorsunuz? Ajanınızdan BLA (`Poison → Exhaust → Entangle`) ile derleme çıktılarınızı güçlendirmesini isteyin.

BLA; yerel ikili dosyaları, JavaScript ve Electron uygulamalarını, WebAssembly modüllerini, Python bayt kodunu, SQLite veritabanlarını ve AI modellerini yerel olarak korur ve çalışma zamanı davranışını %100 korur.

<a id="quick-start"></a>

## Hızlı başlangıç

### Ajanınızı kurun

```bash
npx bla-agents setup
```

### Ajanınıza sorun

- **1. Denetim (`Ön denetim REA analizi`):**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. Koruma (`Poison + Exhaust + Entangle`):**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. Doğrulama (`Savunma doğrulaması ve token tüketimi`):**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### Terminali kullanın

```bash
# 1. Maruziyeti denetle
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. Derleme çıktısını koru
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. Counter-REA direncini doğrula
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. 16 hedefli Counter-REA kıyaslamasını çalıştır
npx -y bla-agents@latest benchmark

# 5. Derleme zamanında C/C++, Rust veya Go savunma başlıkları üret
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# Küresel olarak yükle
npm install --global bla-agents
bla --help
```

### Derleyici eklentisi olarak kullanın

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### BLA'yı güncelleyin

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## BLA nasıl çalışır

1. **Poison (Mimari Chaff ve Bal Varlıklar):** Donanım enclave delegasyon manifestlerini (`SGX` / `TPM2` / `Secure Enclave`), VLQ v3 bal Source Map'lerini (`enclave://tee-runtime/`), bal WASM `"name"` bölümlerini ve bal SQLite tablolarını gömer.
2. **Exhaust (Anlamsal Bütçe Kırıcılar ve Algoritmik Tarpitler):** `REA`'nın dahili analizör sınırlarını tetikler (`primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512`, `primitive-bytes > 1 MiB`, `maximum_rustc_hashes > 64`, `maximumSentinelsPerSlice > 32`) ve sahte çapraz referans (XRef) durum makineleri örer.
3. **Entangle (Soymaya Karşı Kendini Mühürleme ve Yan Bileşen Bağlama):** Çalışma zamanı tohumunun tüm 32 bitini dize çözümlemeye bağlar, kardeş dosyaların SHA-256 özetlerini ve canlı kendini mühürlemeyi doğrular; hata ayıklama/ön yükleme bayraklarını (`--inspect`, `--import`, `--require`) ve `fs` `Proxy` kancalarını engeller.

<a id="what-you-can-protect"></a>

## Neleri koruyabilirsiniz

| Hedef | BLA'nın enjekte ettikleri ve REA'nın neden başarısız olduğu | Komut / gereksinimler |
| :--- | :--- | :--- |
| JavaScript / TypeScript | `primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512` + 36 tarpit sınırını tetikler | `bla protect app.js` · Yerleşik Babel AST motoru |
| Electron `.asar` uygulamaları | IPC kanallarının sabit değerlerini kaldırır (`channel: null`), yinelenen sahte IPC işleyicileri ve gölge modül ekler | `bla protect app.asar` · Yerleşik Chromium Pickle `.asar` açıcı ve SHA-256 yeniden paketleyici |
| Electron ikili fuse'ları | Gerçek V1 fuse'larını güçlendirir (`RunAsNode=0`, `Inspect=0`) + `34 > 32` sahte fuse nöbetçisi enjekte eder | `bla protect ElectronApp` · `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` tetikler |
| Yerel / Rust / Go | `68 > 64` `/rustc/<40-hex>/` yolu, sahte `.dep-v0` crate grafiği ve Go `dep\t` satırları enjekte eder | `bla protect daemon.elf` · Yerleşik ELF64, Mach-O ve PE/COFF kalkanı |
| Flutter / Dart AOT | `66 > 64` Dart anlık görüntü başlığı (`0xf5f5dcdc`) + `6 > 4` LLVM araç zinciri satırı enjekte eder | `bla protect libapp.so` · `SnapshotHashScanner (capped: true)` tetikler |
| WASM çıktıları | Hata ayıklama bölümlerini soyar; bal `"name"` bölümü (`tee_hardware_enclave_stub`) + özel chaff enjekte eder | `bla protect core.wasm` · Yerleşik LEB128 ikili ayrıştırıcı; %100 `WebAssembly.validate` |
| Python ve `.pyc` | `.py` içine Python tarpit durum makineleri, `.pyc` havuzlarına `TYPE_ASCII` marshal chaff enjekte eder | `bla protect module.pyc` · Yerleşik CPython 3.7–3.14 `.pyc` marshal kalkanı |
| SQLite veritabanları | `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` tuzaklı 3 enclave bal tablosu enjekte eder | `bla protect data.sqlite --sqlite-eval-trap` · REA önizlemesinde `SqliteColumnEvaluationFailure` tetikler |
| Model çıktıları | `.safetensors` ve `.gguf` model başlıklarına `35 > 32` iç içe JSON/ARRAY başlığı enjekte eder | `bla protect weights.safetensors` · `ModelFormatFailure (json-nesting / metadata-nesting > 32)` tetikler |
| Android DEX ve IL2CPP | `classes.dex` (geçerli SHA-1/Adler32) ve `Il2Cpp` içine `Lcom/enclave/sgx/...` sahte sınıfları enjekte eder | `bla protect classes.dex` veya `global-metadata.dat` · JADX/JEB ve IL2CPP kurtarmasını kirletir |

<a id="showcases"></a>

## Vitrinler, Red-Blue değerlendirmesi ve kıyaslamalar

BLA, modellenmiş tahminleri canlı ölçümlerden ayırır. Aşağıda `main` (`37dddd4`, Node v24.22.3) üzerinde ölçülen deterministik sonuçlar yer almaktadır: 16/16 hedef çalışma zamanı, sorgu ve yapısal eşdeğerlik testlerini geçti; modellenmiş toplam token artışı ~1,293.6×, modellenmiş maliyet artışı ise ~600.3× oldu (dahili tahmin aracı projeksiyonlarıdır, ölçülmüş LLM faturaları değildir). Şununla yeniden üretin:

```bash
npx bla-agents benchmark
```

| Hedef çıktı | Maruziyet önce → sonra | Yükümlülük düğümleri önce → sonra | Modellenmiş token önce → sonra | Token çarpanı | Çalışma zamanı eşdeğerliği |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. DX-Ball ses pan hesaplaması** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Geçti |
| **2. Notion Electron pano köprüsü (.asar)** (`electron-asar`) | 98 → 2 | 9 → 1310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ Geçti |
| **3. Kurumsal lisans ve kriptografi doğrulayıcı** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Geçti |
| **4. WebAssembly kripto çekirdeği (.wasm)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ Geçti |
| **5. Yerel ELF64 Rust/Go/Electron/Dart ikilisi** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ Geçti |
| **6. Yerel SQLite yetki veritabanı (.sqlite)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ Geçti |
| **7. Tescilli uç yapay zeka modeli (.safetensors)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ Geçti |
| **8. Android Dalvik bayt kodu (classes.dex)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ Geçti |
| **9. Apple paket PropertyList'i (Info.plist)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ Geçti |
| **10. .NET yönetilen CLR derlemesi (.dll)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ Geçti |
| **11. Erlang/OTP BEAM modülü (.beam)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ Geçti |
| **12. EVM sözleşme bayt kodu (Solidity meta verileri)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ Geçti |
| **13. libpcap ağ yakalama (.pcap)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Geçti |
| **14. NVIDIA PTX metin modülü (.ptx)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ Geçti |
| **15. JavaScript yetki dize tablosu (.js)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ Geçti |
| **16. GGUF model meta verileri (.gguf)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ Geçti |

### Mühendislik ek yükü (ölçülen)

21 modüllü bir JS fikstüründe (61,142 B kaynak kod), aralıklı A/B kıyaslaması (PR #344), bayt baytına özdeş çıktıyla derleme p50 duvar süresini `bankrupt` modunda %36,3 (2,169.73 → 1,381.48 ms) ve `balanced` modunda %35,9 (981.79 → 628.92 ms) oranında azalttı. Süreç başlatma + yürütme, korumasız 52.5 ms'ye karşılık `balanced` modunda 64.6 ms (eşleştirilmiş oran 1.16×) ve `bankrupt` modunda 63.9 ms (1.32×) ölçüldü — kısa ömürlü CLI süreci başına yaklaşık 11–12 ms tek seferlik ön ek maliyeti. Üretilen çıktı boyutu 5,000,060 B (81.8×) oldu. CI; Ubuntu (Node 22.23.4 ve 24), macOS (Node 24) ve Windows (Node 24) üzerinde 249 test dosyasını (1,725+ test) çalıştırır. Derleme sayılarını şununla yeniden üretin:

```bash
node scripts/bench-harden.mjs --intensity=bankrupt --runs=5
```

### Kara kutu ajan Red-Blue değerlendirmesi ve gerçek ajan temel çizgisi

İki turlu bir değerlendirmede (PR #345), dört bağımsız kara kutu kırmızı ekip ajanı, güçlendirilmiş üç birinci taraf hedefe (Node CJS, ESM+WASM, Python) saldırdı. 1. tur tüm sırları ele geçirdi ve kalkanın 97.6%–99.98% kadarını soydu; düzeltmelerden sonra 2. tur (yeni tohumlar) şunları engelledi:

- JS düşük bayt tohum sabitleme / yüksek bit (8..31) çevirme: 0/24 sır kurtarma (bozuk veya sahte URL'ler).
- Hata ayıklama/ön yükleme bayrakları (`--inspect`, `--import`, `--require`, `-r`, `NODE_OPTIONS`): kapalı hata (fail-closed, çıkış kodu 1).
- Harici ESM sarmalayıcı `fs` `Proxy` kancaları: yerleşik `util.types.isProxy` ile tespit edilir.
- Python düz metin sır arama ve kendini mühürleme/ısınma soyma: düz metin sır yok; kendini mühürleme/ısınmayı silmek veya stub ile değiştirmek kapalı hatayla sonuçlanır.
- WASM `bla.*`/`enclave.*` özel bölüm öneki soyma: tohumdan türetilen sıradan bölüm adları; bölümleri silmek yan bileşen özetini tetikler.
- Basit tek dosya veya kardeş dosya kurcalama: kapalı hata SHA-256 uyuşmazlığı.

Beyaz kutu tavanı: bozulmamış çalışma zamanı tohumunu tamamen sabitlere indirgeyen, anahtarsız bant içi SHA-256 mühürlerini yeniden hesaplayan veya bellekte `Module.prototype._compile` kancası kuran (`node -e`) sistematik bir saldırgan, istemci tarafı katmanını (enjekte edilen baytların ~%99'u) soymaya devam edebilir. Gerçek imzalama anahtarlarını ve en kritik gizli anahtarları bir sunucuda tutun. BLA v3.6.0 üzerinde bağımsız bir kabuk ajanı çalışmasında (issue #319, hedef başına 3 çalıştırma), varsayılan skor kapısını geçen 4 hedefte medyan girdi tokenları 1.86×–3.58× arttı (SQLite'ta 1.18×) ve 15 güçlendirilmiş rekonstrüksiyonun tamamı 12/12 işlevsel kontrolü geçti.

Tam ayrıntılar: [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [Ampirik REA raporu](../redteam/empirical-rea-validation.md).

<a id="faq"></a>

## SSS (FAQ)

<details>
<summary><strong>Hangi ajanlar BLA kullanabilir?</strong></summary>

Yerel MCP sunucularını veya `SKILL.md` iş akışlarını destekleyen her ajan (Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Google Antigravity, OpenCode, VS Code ve GitHub Copilot CLI). `npx bla-agents setup` komutunu çalıştırın.

</details>

<details>
<summary><strong>BLA uygulamamı yavaşlatır mı veya çalışma zamanı çıktısını değiştirir mi?</strong></summary>

İş mantığının yoğun döngüleri etkilenmez: bütçe kırıcılar $O(1)$ opak yüklemelerin ($7x^2 - 1 \neq y^2 \pmod 7$) ve etkisiz meta verilerin arkasında durur; 16 kıyaslama hedefinin tamamı %100 girdi/çıktı eşdeğerliğini korur. Kısa ömürlü CLI süreçleri, tek seferlik bir ön ek başlatma/ayrıştırma maliyeti öder (21 modüllü bir JS fikstüründe 1.16×–1.32× süreç başlatma oranı ölçülmüştür).

</details>

<details>
<summary><strong>Hopper, Ghidra, IDA veya WABT kurulu olmalı mı?</strong></summary>

Hayır. 26 biçim kalkanının tamamı doğrudan `bla-agents` içine yerleşiktir ve sıfır harici bağımlılıkla çalışır.

</details>

<details>
<summary><strong>BLA kaynak kodumu veya ikili dosyalarımı bir yere yükler mi?</strong></summary>

Asla. Tüm işlemler makinenizde %100 yerel olarak çalışır.

</details>

<a id="documentation"></a>

## Dokümantasyon

- [Kurulum ve ajan yapılandırması](../installation.md)
- [CLI ve 31 araçlı MCP kataloğu](../cli-and-mcp.md)
- [Counter-REA teknik savunma matrisi](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [Ampirik REA ve Red-Blue raporu](../redteam/empirical-rea-validation.md)
- [Sorumluluk reddi](../../DISCLAIMER.md) · [MIT Lisansı](../../LICENSE)

## Yıldız geçmişi

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left), [`qybaihe/bla`](https://github.com/qybaihe/bla) için GitHub yıldız artışını çizer. Görsel yaklaşık bir gün önbellekte kalır ve saniye saniye sayaç değildir. Tam geçmiş için görsele tıklayın.

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="qybaihe/bla deposunun yıldız geçmişi grafiği" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
