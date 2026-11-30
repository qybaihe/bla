<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · **日本語** · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### バイナリ、アプリケーション、ランタイム動作を AI リバースエンジニアリングから防御する単一の MCP & CLI シールド。

**あなたが作った機能を守り抜く。バイナリレベルで AI エージェントの複製を無力化する。**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[クイックスタート](#quick-start) · [BLA の仕組み](#how-bla-works) · [保護できるターゲット](#what-you-can-protect) · [ショーケースとベンチマーク](#showcases) · [よくある質問 (FAQ)](#faq) · [ドキュメント](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> [qybaihe/bla](https://github.com/qybaihe/bla) リポジトリまたは [bla-agents npm パッケージ](https://www.npmjs.com/package/bla-agents) から BLA を入手してください。

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="Before BLA vs After npx bla-agents protect" width="1200" />

<br />

</div>

---

REA やコーディングエージェントにアプリを解析され、数秒でコアロジックを複製されるのを防ぎたいですか？エージェントに BLA（`Poison → Exhaust → Hallucinate`）でビルド成果物を保護させましょう。ソースコードの書き換えなしで露出度を監査し、エンクレーブのデコイとアルゴリズム・ターピットを注入して、自動再構築を確実に失敗させます。

BLA はネイティブバイナリ、JavaScript / Electron アプリ、WebAssembly、Python バイトコード、SQLite データベース、AI モデル（GGUF / safetensors）、モバイルパッケージの保護ツールにエージェントを接続します。処理はすべてローカルで実行され、元のランタイム動作を 100% 維持します。

<a id="quick-start"></a>

## クイックスタート

### エージェントのセットアップ

```bash
npx bla-agents setup
```

### エージェントへの指示プロンプト

- **1. 監査（REA 事前監査）：**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. 保護（`Poison + Exhaust + Hallucinate`）：**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. 検証（防御効果とトークン消費の検証）：**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### ターミナルでの使用

```bash
# 1. 露出度の監査
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. ビルド成果物の保護
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. Counter-REA 耐性の検証
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. 16 ターゲットの Counter-REA ベンチマークを実行
npx -y bla-agents@latest benchmark

# 5. コンパイル時の C/C++、Rust、Go 防御ヘッダーを生成
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# グローバルインストール
npm install --global bla-agents
bla --help
```

### バンドラープラグインでの使用

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### BLA のアップデート

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## BLA の仕組み

1. **Poison（アーキテクチャレベルのチャフとハニー資産）：** ハードウェアエンクレーブの委任マニフェスト（`SGX` / `TPM2` / `Secure Enclave`）、VLQ v3 ハニー Source Map、ハニー WASM `"name"` セクション、ハニー SQLite テーブルを埋め込みます。
2. **Exhaust（セマンティック予算ブレーカーとアルゴリズム・ターピット）：** `REA` の内部分析器の既定上限（`primitive-candidates > 256`、`alias-selections > 512`、`getter-expansion > 512`、`primitive-bytes > 1 MiB`、`maximum_rustc_hashes > 64`、`maximumSentinelsPerSlice > 32`）を突破させ、偽のクロスリファレンス状態機械を織り込みます。
3. **Entangle（剥離防止セルフシールとサイドカー結合）：** ランタイムシードの全 32 ビットを文字列デコードに結合し、兄弟ファイルの SHA-256 ハッシュとライブセルフシールを検証するとともに、デバッグ／プリロードフラグ（`--inspect`、`--import`、`--require`）や `fs` Proxy フックをブロックします。

<a id="what-you-can-protect"></a>

## 保護できるターゲット

| ターゲット | BLA が注入する内容と REA の失敗原理 | コマンド / 要件 |
| :--- | :--- | :--- |
| JavaScript / TypeScript | `primitive-candidates > 256`、`alias-selections > 512`、`getter-expansion > 512` および 36 個のターピットを起動 | `bla protect app.js` · 内蔵 Babel AST エンジン |
| Electron `.asar` アプリ | IPC チャネルのリテラル表現を排除し（`channel: null`）、重複するデコイ IPC ハンドラーとシャドウモジュールを追加 | `bla protect app.asar` · 内蔵 Chromium Pickle `.asar` 展開器と SHA-256 再パック器 |
| Electron バイナリヒューズ | 実際の V1 ヒューズを強化し（`RunAsNode=0`、`Inspect=0`）、`34 > 32` 個のデコイヒューズセンチネルを注入 | `bla protect ElectronApp` · `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` を起動 |
| Native / Rust / Go | `68 > 64` 個の `/rustc/<40-hex>/` パス、デコイ `.dep-v0` クレートグラフ、Go の `dep\t` 行を注入 | `bla protect daemon.elf` · 内蔵 ELF64、Mach-O、PE/COFF シールド |
| Flutter / Dart AOT | `66 > 64` 個の Dart スナップショットヘッダー（`0xf5f5dcdc`）と `6 > 4` 行の LLVM ツールチェーン識別行を注入 | `bla protect libapp.so` · `SnapshotHashScanner (capped: true)` を起動 |
| WASM 成果物 | デバッグセクションを除去し、ハニー `"name"` セクション（`tee_hardware_enclave_stub`）とカスタムチャフを注入 | `bla protect core.wasm` · 内蔵 LEB128 バイナリパーサー。100% `WebAssembly.validate` 準拠 |
| Python と `.pyc` | `.py` に Python ターピット状態機械を注入し、`.pyc` プールに `TYPE_ASCII` マーシャルチャフを注入 | `bla protect module.pyc` · 内蔵 CPython 3.7–3.14 `.pyc` マーシャルシールド |
| SQLite データベース | `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` トラップを含む 3 つのエンクレーブ・ハニーテーブルを注入 | `bla protect data.sqlite --sqlite-eval-trap` · REA プレビュー時に `SqliteColumnEvaluationFailure` を起動 |
| モデル成果物 | `.safetensors` と `.gguf` モデルヘッダーに `35 > 32` レベルのネストされた JSON/ARRAY ヘッダーを注入 | `bla protect weights.safetensors` · `ModelFormatFailure (json-nesting / metadata-nesting > 32)` を起動 |
| Android DEX と IL2CPP | `classes.dex`（有効な SHA-1/Adler32）と `Il2Cpp` に `Lcom/enclave/sgx/...` デコイクラスを注入 | `bla protect classes.dex` または `global-metadata.dat` · JADX/JEB および IL2CPP の復元を汚染 |

<a id="showcases"></a>

## ショーケース、レッドブルー評価とベンチマーク

BLA はモデル推定値と実測値を明確に区別しています。以下は `main`（`37dddd4`、Node v24.22.3）で測定された確定的な結果です。16/16 のターゲットが実行時／クエリ／構造の等価性を通過し、モデル推定の合計トークン増幅率は約 **1,293.6×**、モデル推定のコスト増幅率は約 **600.3×** でした（内部推定器による投影値であり、実際の LLM 請求額ではありません）。`npx bla-agents benchmark` で再現できます。

| ターゲット成果物 | 露出スコア（前 → 後） | 義務ノード（前 → 後） | モデル推定トークン（前 → 後） | トークン増幅率 | 実行時の等価性 |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. DX-Ball サウンドパン計算** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ 合格 |
| **2. Notion Electron クリップボードブリッジ (.asar)** (`electron-asar`) | 98 → 2 | 9 → 1,310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ 合格 |
| **3. エンタープライズライセンスと暗号検証器** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ 合格 |
| **4. WebAssembly 暗号カーネル (.wasm)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ 合格 |
| **5. ネイティブ ELF64 Rust/Go/Electron/Dart バイナリ** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ 合格 |
| **6. ローカル SQLite 権限データベース (.sqlite)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ 合格 |
| **7. 独自エッジ AI モデル (.safetensors)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ 合格 |
| **8. Android Dalvik バイトコード (classes.dex)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ 合格 |
| **9. Apple Bundle プロパティリスト (Info.plist)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ 合格 |
| **10. .NET マネージド CLR アセンブリ (.dll)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ 合格 |
| **11. Erlang/OTP BEAM モジュール (.beam)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ 合格 |
| **12. EVM コントラクトバイトコード（Solidity メタデータ）** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ 合格 |
| **13. libpcap ネットワークキャプチャ (.pcap)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ 合格 |
| **14. NVIDIA PTX テキストモジュール (.ptx)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ 合格 |
| **15. JavaScript 権限文字列テーブル (.js)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ 合格 |
| **16. GGUF モデルメタデータ (.gguf)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ 合格 |

### エンジニアリング・オーバーヘッド（実測）

21 モジュールの JS フィクスチャ（61,142 B のソースコード）を対象に、インターリーブ方式の A/B ベンチマーク（PR #344）を実施したところ、ビルドの p50 実時間は `bankrupt` で 36.3%（2,169.73 → 1,381.48 ms）、`balanced` で 35.9%（981.79 → 628.92 ms）短縮され、出力はバイト単位で完全に一致しました。プロセスの起動＋実行時間は、未保護で 52.5 ms、`balanced` で 64.6 ms（ペア比 1.16×）、`bankrupt` で 63.9 ms（1.32×）でした。これは、短命な CLI プロセスごとに約 11–12 ms の一回限りのプリアンブル・コストに相当します。生成された成果物のサイズは 5,000,060 B（81.8×）でした。CI では、Ubuntu（Node 22.23.4 および 24）、macOS（Node 24）、Windows（Node 24）上で 249 個のテストファイル（1,725+ テスト）を実行しています。ビルド数値は `node scripts/bench-harden.mjs --intensity=bankrupt --runs=5` で再現できます。

### ブラックボックスエージェントのレッドブルー評価と実エージェントのベースライン

2 ラウンドの評価（PR #345）では、4 つの独立したブラックボックス・レッドチームエージェントが、保護済みの 3 つの第一者ターゲット（Node CJS、ESM+WASM、Python）を攻撃しました。ラウンド 1 ではすべての秘密が復元され、シールドの 97.6%–99.98% が剥離されました。修正後のラウンド 2（新規シード）では、以下の攻撃をブロックしました。

- **JS の低位バイトシード固定／上位ビット（8..31）反転：** 秘密の復元は 0/24 件（文字化けまたはデコイ URL のみ）。
- **デバッグ／プリロードフラグ（`--inspect`、`--import`、`--require`、`-r`、`NODE_OPTIONS`）：** フェイルクローズ（終了コード 1）。
- **外部 ESM ラッパーによる `fs` Proxy フック：** ネイティブの `util.types.isProxy` によって検出。
- **Python の平文秘密の grep、セルフシール／ウォームアップの剥離：** 平文の秘密は残存せず、セルフシール／ウォームアップの削除やスタブ化はフェイルクローズになります。
- **WASM の `bla.*` / `enclave.*` カスタムセクション接頭辞による剥離：** シードから派生した一般的なセクション名を使用し、セクションの削除はサイドカーハッシュの不一致を引き起こします。
- **単一ファイルまたは兄弟ファイルの単純な改ざん：** SHA-256 の不一致によりフェイルクローズになります。

**ホワイトボックスの限界：** 完全なランタイムシードを定数畳み込みで解読し、帯域内の無鍵 SHA-256 シールを再計算するか、メモリ内で `Module.prototype._compile`（`node -e`）をフックする系統的な攻撃者は、依然としてクライアント側の層（注入バイトの約 99%）を剥離できます。実際の署名鍵や最重要機密は必ずサーバー側に保管してください。BLA v3.6.0 に関する独立したシェルエージェント調査（issue #319、ターゲットごとに 3 回実行）では、既定のスコアゲートを通過した 4 つのターゲットで入力トークンの中央値が 1.86×–3.58× 増加し（SQLite では 1.18×）、15 回すべての保護済み再構築が 12/12 の機能チェックを通過しました。

詳細：[README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [REA 実証レポート](../redteam/empirical-rea-validation.md)。

<a id="faq"></a>

## よくある質問 (FAQ)

<details>
<summary><strong>どのエージェントが BLA を使用できますか？</strong></summary>

ローカルの MCP サーバーまたは `SKILL.md` ワークフローに対応するあらゆるエージェント（Claude Code、Cursor、Codex、Gemini CLI、Windsurf、Google Antigravity、OpenCode、VS Code、GitHub Copilot CLI）で使用できます。`npx bla-agents setup` を実行してください。

</details>

<details>
<summary><strong>BLA はアプリの動作を遅くしたり、実行時の出力を変更したりしますか？</strong></summary>

ビジネスロジックのホットループには影響ありません。予算ブレーカーは $O(1)$ の数論的不透明述語（$7x^2 - 1 \neq y^2 \pmod 7$）と不活性なメタデータの背後に配置されており、16 個すべてのベンチマークターゲットで 100% の入出力等価性を維持しています。短命な CLI プロセスでは、一回限りのプリアンブル起動／解析コストが発生します（21 モジュールの JS フィクスチャで実測されたプロセス起動比は 1.16×–1.32×）。

</details>

<details>
<summary><strong>Hopper、Ghidra、IDA、WABT をインストールする必要がありますか？</strong></summary>

いいえ。26 個すべてのフォーマットシールドが `bla-agents` に直接組み込まれており、外部依存関係は一切ありません。

</details>

<details>
<summary><strong>BLA はソースコードやバイナリをどこかにアップロードしますか？</strong></summary>

決してありません。すべての操作はお使いのマシン上で 100% ローカルに実行されます。

</details>

<a id="documentation"></a>

## ドキュメント

- [インストールとエージェントのセットアップ](../installation.md)
- [CLI と 31 個の MCP ツールカタログ](../cli-and-mcp.md)
- [Counter-REA 技術防御マトリックス](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [REA 実証・レッドブルーレポート](../redteam/empirical-rea-validation.md)
- [免責事項](../../DISCLAIMER.md) · [MIT ライセンス](../../LICENSE)

## Star の推移

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) が [`qybaihe/bla`](https://github.com/qybaihe/bla) の GitHub Star 増加を描きます。画像は約1日キャッシュされ、秒単位の件数ではありません。画像を選ぶと全履歴が開きます。

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="qybaihe/bla リポジトリの Star 推移グラフ" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
