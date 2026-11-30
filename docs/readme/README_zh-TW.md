<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · **繁體中文** · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### 一個覆蓋二進位檔、桌面與前端應用、資料庫、AI 模型及執行期行為的反 AI 逆向工程 MCP 與 CLI 護盾。

**打造你的核心功能。從二進位底層致盲一切企圖複製它的 AI 代理。**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[快速開始](#quick-start) · [BLA 運作原理](#how-bla-works) · [你可以保護哪些目標](#what-you-can-protect) · [實戰案例與基準測試](#showcases) · [常見問題 (FAQ)](#faq) · [文件](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> 請從 [qybaihe/bla](https://github.com/qybaihe/bla) 儲存庫或 [bla-agents npm 套件](https://www.npmjs.com/package/bla-agents) 取得 BLA。

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="Before BLA vs After npx bla-agents protect" width="1200" />

<br />

</div>

---

擔心別人用 REA 或 AI 程式設計代理指向你發佈的軟體，幾十秒內扒光並複製你的核心邏輯？直接讓你的 Agent 用 BLA（`Poison → Exhaust → Hallucinate`）為建置產物加上對抗護盾。它無需改寫原始碼即可掃描暴露面、植入架構級飛地迷霧與演算法算力沼澤（Tarpits），並驗證自動化逆向徹底失效。

BLA 將你的程式設計代理連接到原生二進位檔、JavaScript 與 Electron 應用、WebAssembly 模組、Python 位元組碼、SQLite 資料庫、AI 模型權重與行動端套件的保護工具。所有保護均在本地運行，100% 保持原有執行期行為不變。

<a id="quick-start"></a>

## 快速開始

### 設定你的 Agent

```bash
npx bla-agents setup
```

### 直接向你的 Agent 提問

- **1. 稽核（REA 事前暴露評估）：**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. 防護（`Poison + Exhaust + Hallucinate`）：**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. 驗證（防護效果與 Token 消耗驗證）：**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### 使用終端機命令

```bash
# 1. 稽核暴露面
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. 防護建置產物
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. 驗證 Counter-REA 防護能力
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. 執行 16 個目標的 Counter-REA 基準測試
npx -y bla-agents@latest benchmark

# 5. 產生編譯期 C/C++、Rust 或 Go 防護標頭檔
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# 全域安裝
npm install --global bla-agents
bla --help
```

### 在打包工具中使用

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### 更新 BLA

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## BLA 運作原理

1. **Poison（架構級干擾與蜜罐資產）：** 植入硬體飛地委派清單（`SGX` / `TPM2` / `Secure Enclave`）、VLQ v3 蜜罐 Source Map、蜜罐 WASM `"name"` 區段，以及蜜罐 SQLite 資料表。
2. **Exhaust（語意預算爆破與演算法沼澤）：** 觸發 `REA` 內部分析器的預設上限（`primitive-candidates > 256`、`alias-selections > 512`、`getter-expansion > 512`、`primitive-bytes > 1 MiB`、`maximum_rustc_hashes > 64`、`maximumSentinelsPerSlice > 32`），並織入偽造的交叉引用（XRef）狀態機。
3. **Entangle（防剝離自封印與 Sidecar 綁定）：** 將執行期種子的全部 32 位元耦合進字串解碼，驗證同層檔案的 SHA-256 雜湊與即時自封印，並封鎖偵錯／預先載入旗標（`--inspect`、`--import`、`--require`）及 `fs` Proxy 鉤子。

<a id="what-you-can-protect"></a>

## 你可以保護哪些目標

| 目標 | BLA 注入的內容與 REA 失效方式 | 命令 / 需求 |
| :--- | :--- | :--- |
| JavaScript / TypeScript | 觸發 `primitive-candidates > 256`、`alias-selections > 512`、`getter-expansion > 512` 及 36 個演算法沼澤 | `bla protect app.js` · 內建 Babel AST 引擎 |
| Electron `.asar` 應用 | 將 IPC 通道去字面量化（`channel: null`），注入重複的誘餌 IPC 處理常式與影子模組 | `bla protect app.asar` · 內建 Chromium Pickle `.asar` 解包器與 SHA-256 重新封裝器 |
| Electron 二進位熔斷絲（Fuses） | 加固真實的 V1 熔斷絲（`RunAsNode=0`、`Inspect=0`），並注入 `34 > 32` 個誘餌熔斷絲哨兵 | `bla protect ElectronApp` · 觸發 `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` |
| Native / Rust / Go | 注入 `68 > 64` 個 `/rustc/<40-hex>/` 路徑、誘餌 `.dep-v0` crate 依賴圖及 Go `dep\t` 行 | `bla protect daemon.elf` · 內建 ELF64、Mach-O 與 PE/COFF 護盾 |
| Flutter / Dart AOT | 注入 `66 > 64` 個 Dart 快照標頭（`0xf5f5dcdc`）及 `6 > 4` 行 LLVM 工具鏈識別碼 | `bla protect libapp.so` · 觸發 `SnapshotHashScanner (capped: true)` |
| WASM 產物 | 剝除偵錯區段；注入蜜罐 `"name"` 區段（`tee_hardware_enclave_stub`）與自訂干擾區段 | `bla protect core.wasm` · 內建 LEB128 二進位解析器；100% 通過 `WebAssembly.validate` |
| Python 與 `.pyc` | 向 `.py` 注入 Python 沼澤狀態機，並向 `.pyc` 常數池注入 `TYPE_ASCII` marshal 干擾資料 | `bla protect module.pyc` · 內建 CPython 3.7–3.14 `.pyc` marshal 護盾 |
| SQLite 資料庫 | 注入 3 張飛地蜜罐表，內含 `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` 求值陷阱 | `bla protect data.sqlite --sqlite-eval-trap` · 在 REA 預覽時觸發 `SqliteColumnEvaluationFailure` |
| 模型產物 | 向 `.safetensors` 與 `.gguf` 模型標頭注入 `35 > 32` 層巢狀 JSON/ARRAY 標頭 | `bla protect weights.safetensors` · 觸發 `ModelFormatFailure (json-nesting / metadata-nesting > 32)` |
| Android DEX 與 IL2CPP | 向 `classes.dex`（有效 SHA-1/Adler32）與 `Il2Cpp` 注入 `Lcom/enclave/sgx/...` 誘餌類別 | `bla protect classes.dex` 或 `global-metadata.dat` · 污染 JADX/JEB 與 IL2CPP 還原結果 |

<a id="showcases"></a>

## 實戰案例、紅藍對抗與基準測試

BLA 明確區分模型估算與實機測量。以下是在 `main`（`37dddd4`，Node v24.22.3）上測得的確定性結果：16/16 個目標通過執行期／查詢／結構等價驗證；模型估算的整體 Token 放大倍率約為 **1,293.6×**，估算成本放大倍率約為 **600.3×**（內部估算器投影值，並非實際計費的 LLM 帳單）。可使用 `npx bla-agents benchmark` 重現。

| 目標產物 | 暴露分（前 → 後） | 義務節點（前 → 後） | 模型化 Token（前 → 後） | Token 放大倍率 | 執行期等價 |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. DX-Ball 聲道平移運算** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ 通過 |
| **2. Notion Electron 剪貼簿橋接器 (.asar)** (`electron-asar`) | 98 → 2 | 9 → 1,310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ 通過 |
| **3. 企業級授權與密碼學驗證器** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ 通過 |
| **4. WebAssembly 密碼學核心 (.wasm)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ 通過 |
| **5. Native ELF64 Rust/Go/Electron/Dart 二進位檔** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ 通過 |
| **6. 本地 SQLite 授權資料庫 (.sqlite)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ 通過 |
| **7. 專有邊緣 AI 模型 (.safetensors)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ 通過 |
| **8. Android Dalvik 位元組碼 (classes.dex)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ 通過 |
| **9. Apple Bundle 屬性表 (Info.plist)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ 通過 |
| **10. .NET 受控 CLR 組件 (.dll)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ 通過 |
| **11. Erlang/OTP BEAM 模組 (.beam)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ 通過 |
| **12. EVM 合約位元組碼（Solidity 中繼資料）** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ 通過 |
| **13. libpcap 網路封包擷取 (.pcap)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ 通過 |
| **14. NVIDIA PTX 文字模組 (.ptx)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ 通過 |
| **15. JavaScript 授權字串表 (.js)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ 通過 |
| **16. GGUF 模型中繼資料 (.gguf)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ 通過 |

### 工程開銷實測

在 21 個模組的 JS 測試夾具（61,142 B 原始碼）上，交錯式 A/B 基準測試（PR #344）將建置 p50 牆鐘時間在 `bankrupt` 強度下縮短了 36.3%（2,169.73 → 1,381.48 ms），在 `balanced` 強度下縮短了 35.9%（981.79 → 628.92 ms），且產出位元組完全一致。行程啟動＋執行時間實測：未加固為 52.5 ms，`balanced` 為 64.6 ms（配對比值 1.16×），`bankrupt` 為 63.9 ms（1.32×）——相當於每個短生命週期 CLI 行程約 11–12 ms 的一次性序言開銷。加固後產物大小為 5,000,060 B（81.8×）。CI 涵蓋 249 個測試檔案（1,725+ 項測試），執行於 Ubuntu（Node 22.23.4 與 24）、macOS（Node 24）及 Windows（Node 24）。可使用 `node scripts/bench-harden.mjs --intensity=bankrupt --runs=5` 重現建置數據。

### 黑盒 Agent 紅藍對抗評估與真實 Agent 基線

在兩輪評估（PR #345）中，4 個獨立的黑盒紅隊 Agent 攻擊了 3 個經過加固的第一方目標（Node CJS、ESM+WASM、Python）。第一輪成功還原了所有秘密，並剝除了 97.6%–99.98% 的護盾；修復後，第二輪（更換全新種子）阻斷了以下攻擊：

- **JS 低位元組種子固定／高位元（8..31）翻轉：** 0/24 次秘密還原成功（僅輸出亂碼或誘餌 URL）。
- **偵錯／預先載入旗標（`--inspect`、`--import`、`--require`、`-r`、`NODE_OPTIONS`）：** 失敗關閉（fail-closed，退出碼 1）。
- **外部 ESM 包裝模組注入 `fs` Proxy 鉤子：** 透過原生 `util.types.isProxy` 偵測並阻斷。
- **Python 明文秘密 grep 與自封印／暖機剝離：** 無明文秘密殘留；刪除或打樁自封印／暖機邏輯會觸發失敗關閉。
- **WASM `bla.*` / `enclave.*` 自訂區段前綴剝離：** 改用種子衍生的普通區段名稱；刪除區段會觸發 sidecar 雜湊不匹配。
- **單一檔案或同層檔案的直接篡改：** SHA-256 雜湊不匹配，失敗關閉。

**白盒天花板：** 若系統性攻擊者將完整的執行期種子做常量折疊（constant-folding）、重新計算帶內無金鑰的 SHA-256 封印，或在記憶體中鉤住 `Module.prototype._compile`（`node -e`），仍能剝離客戶端防護層（約 99% 的注入位元組）。請務必將真實的簽章金鑰與核心機密保存在伺服器端。在一項針對 BLA v3.6.0 的獨立 Shell Agent 研究（issue #319，每個目標執行 3 次）中，通過預設分數門檻的 4 個目標其輸入 Token 中位數增長了 1.86×–3.58×（SQLite 為 1.18×），且全部 15 次加固還原均通過了 12/12 項功能檢查。

完整細節：[README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [實證 REA 報告](../redteam/empirical-rea-validation.md)。

<a id="faq"></a>

## 常見問題 (FAQ)

<details>
<summary><strong>哪些 Agent 可以使用 BLA？</strong></summary>

任何支援本地 MCP 伺服器或 `SKILL.md` 工作流程的 Agent 均可使用（包括 Claude Code、Cursor、Codex、Gemini CLI、Windsurf、Google Antigravity、OpenCode、VS Code 與 GitHub Copilot CLI）。請執行 `npx bla-agents setup` 進行設定。

</details>

<details>
<summary><strong>BLA 會拖慢我的應用程式或改變其執行期輸出嗎？</strong></summary>

不會影響業務熱迴圈：預算爆破邏輯位於 $O(1)$ 數論不透明謂詞（$7x^2 - 1 \neq y^2 \pmod 7$）與惰性中繼資料之後，且全部 16 個基準測試目標均保持 100% 輸入／輸出等價。短生命週期的 CLI 行程需承擔一次性序言啟動／解析開銷（在 21 個模組的 JS 夾具上實測行程啟動比值為 1.16×–1.32×）。

</details>

<details>
<summary><strong>我需要安裝 Hopper、Ghidra、IDA 或 WABT 嗎？</strong></summary>

不需要。全部 26 種格式護盾均直接內建於 `bla-agents`，無任何外部依賴。

</details>

<details>
<summary><strong>BLA 會將我的原始碼或二進位檔上傳到任何地方嗎？</strong></summary>

絕不會。所有操作均在您的機器上 100% 本地執行。

</details>

<a id="documentation"></a>

## 文件

- [安裝與 Agent 設定](../installation.md)
- [CLI 與 31 項 MCP 工具目錄](../cli-and-mcp.md)
- [Counter-REA 技術防禦矩陣](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [實證 REA 與紅藍對抗報告](../redteam/empirical-rea-validation.md)
- [免責聲明](../../DISCLAIMER.md) · [MIT 授權條款](../../LICENSE)

## Star 成長

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) 繪製 [`qybaihe/bla`](https://github.com/qybaihe/bla) 的 GitHub Star 成長曲線。圖片由對方快取約一天，不是逐秒計數。點圖片可打開完整歷史。

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="qybaihe/bla 倉庫的 GitHub Star 成長曲線" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
