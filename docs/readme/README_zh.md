<div align="center">

[English](../../README.md) · **简体中文** · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

<br />

<img src="../assets/logo.png" alt="BLA Shield" width="88" />

# BLA: Blind LLM Agents

### **Poison → Exhaust → Hallucinate. 让自动化逆向分析再次“破产”。**

**开源的 Counter-REA 蓝队防御 MCP 服务与 CLI 工具 —— 专为保护软件发布产物免受 AI 逆向分析代理（`morluto/rea`、自动化反编译与大模型逆向流水线）还原而设计，同时保持 100% 运行时等价。**

[![npm version](https://img.shields.io/badge/npm-bla--agents_v3.7.0-2563eb?style=for-the-badge&logo=npm&logoColor=white)](https://www.npmjs.com/package/bla-agents)
[![GitHub Trending](https://img.shields.io/badge/GitHub_Trending-%235_Daily-7c3aed?style=for-the-badge&logo=github&logoColor=white)](https://trendshift.io/repositories/323569)
[![MCP Server](https://img.shields.io/badge/MCP-31_项防御工具-0ea5e9?style=for-the-badge)](../cli-and-mcp.md)
[![Formats](https://img.shields.io/badge/支持格式-26_种构建产物-0284c7?style=for-the-badge)](#支持的产物格式与覆盖矩阵)
[![Counter-REA](https://img.shields.io/badge/Counter--REA-真机实测验证-1d4ed8?style=for-the-badge)](#真机对抗实测结果vs-真实-rea)
[![MIT License](https://img.shields.io/badge/License-MIT-38bdf8?style=for-the-badge)](../../LICENSE)

<p align="center">
  <a href="https://trendshift.io/repositories/323569" target="_blank" rel="noopener noreferrer">
    <img src="../assets/bla-github-trending-badge.png" alt="GitHub Trending — 当日趋势榜第 5 名" width="270" height="54"/>
  </a>
</p>

**[🌐 官方网站 (bla.tools)](https://bla.tools/) · [📖 防御指南](https://bla.tools/guides/) · [📊 基准测试大盘](https://bla.tools/showcase/) · [🎯 CrackMe 竞技场](https://bla.tools/crackme/) · [🏢 企业级定制](https://bla.tools/enterprise/) · [⚖️ 免责声明](../../DISCLAIMER.md)**

[30 秒快速开始](#-30-秒快速开始) · [工作原理（Agent 闭环）](#-工作原理agent-主导的四阶段闭环加固) · [真机实测结果](#真机对抗实测结果vs-真实-rea) · [格式覆盖矩阵](#支持的产物格式与覆盖矩阵) · [16 项基准测试](#基准测试16-个目标产物) · [CrackMe 竞技场](#-红蓝对抗-crackme-竞技场) · [常见问题 (FAQ)](#常见问题-faq)

</div>

---

> [!IMPORTANT]
> **仅限防御性使用：** BLA 严格面向软件开发者与安全团队保护**自有软件知识产权与发布产物**。详见 [DISCLAIMER.md](../../DISCLAIMER.md)。
> 请从官方仓库 [qybaihe/bla](https://github.com/qybaihe/bla) 或 npm 包 [`bla-agents`](https://www.npmjs.com/package/bla-agents) 获取。

<div align="center">
<img src="../assets/bla-vs-rea-showcase.svg" alt="未受保护产物与 BLA 加固产物的逆向分析对比" width="1200" />
</div>

<br />

<table>
<tr>
<td width="33%" valign="top">

### 🔴 未接入 BLA 时
AI 逆向代理（`REA` + 编程 Agent）可在单条命令内解包 `.asar`、还原 SourceMap、配对 IPC 通道、提取 `.wasm` / `.sqlite` / `.safetensors`，在**数十秒、约 $0.20 成本内**完整克隆核心业务逻辑。

</td>
<td width="33%" valign="top">

### 🛡️ 接入 BLA（`bla harden .`）后
REA 的默认分析流程直接撞上它自己的资源配额（`primitive-candidates > 256`、`ASAR > 16 MiB`、`WASM > Wabt 上限`、`SQLite 虚拟生成列陷阱`），陷入高拟真影子状态机，16 项基准的模型化估算 Token 消耗放大 **105.6×–4,817.7×**（基于 `token-estimator.ts` 内部成本模型）。这些配额大多可由调用方调高，含义见[实测结果](#真机对抗实测结果vs-真实-rea)。

</td>
<td width="33%" valign="top">

### ⚡ 100% 运行时等价
所有预算爆破图与诱饵载荷均位于 $O(1)$ 数论不透明谓词（$7x^2 - 1 \neq y^2 \pmod 7$）保护的不可达分支或惰性元数据段中。**16/16** 个基准测试目标 **100% 通过输入/输出等价校验**。

</td>
</tr>
</table>

---

## ⚡ 30 秒快速开始

### 方式一：单条命令一键加固（CLI）
指向任意项目或构建目录，BLA 会自动发现可保护产物（`dist/`、`build/`、`.asar`、`.wasm`、`.sqlite`、`.safetensors`、原生二进制、Python/C/Rust/Go）并依次执行 **暴露审计 → 护盾注入 → 等价验证**：

```bash
# 推荐 Node.js ^22.23.4 或 >=24.0.0
npx bla-agents harden .            # 只写出部分镜像 .bla-hardened/，此时尚未交付
npx bla-agents harden . --apply    # 交付：用加固后的文件替换构建产物
npx bla-agents harden . --restore  # 撤销：恢复原始构建产物
```

请先完成构建——`harden` 只处理构建产物，不会改动工具链文件。`--apply` 只覆盖构建产物（绝不覆盖源码），原始文件备份在项目之外；发布前请对替换后的产物运行你自己的测试。

### 方式二：Agent 主导的闭环源码织入与产物加固（MCP + Skill）
一键将 BLA 注册到你的编程 Agent（支持 **Claude Code、Cursor、Codex、Windsurf、Gemini CLI、GitHub Copilot CLI、VS Code、OpenCode、Antigravity**）：

```bash
npx bla-agents setup
```

随后只需在你的 Agent 中发送一句话：

```text
使用 BLA 对当前项目进行防逆向闭环加固
```

宿主 Agent 将自动编排 BLA 的 31 个 MCP 工具（`bla_weave_plan` → 源码级状态缠绕与字符串加密 → `bla_verify_weave` → `bla_harden` → `bla_verify`），从源码结构到最终产物完成全链路防护。每个结果都带有 `nextSteps`，Agent 会据此把事情做完：先征得你同意，再用加固文件替换构建产物（`apply`），最后运行你的测试。

### 方式三：构建打包插件（Vite / Rollup / Webpack / esbuild）
在前端或全栈构建阶段自动保护 JS 分包、注入 VLQ v3 诱饵 SourceMap 并加固 `.wasm` 模块：

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

---

## 🧠 工作原理：Agent 主导的四阶段闭环加固

传统混淆器仅做标识符重命名（如 `_0x1a2b`），在大语言模型的控制流归纳能力面前形同虚设；而重型商业虚拟化壳则容易破坏跨平台构建并带来高昂的性能损耗。

**BLA 3.x 将宿主 Agent 的源码级手术织入与 19+ 种格式原生护盾深度结合：**

```mermaid
flowchart LR
  subgraph S1["阶段 1 · 侦察与规划"]
    A["bla_audit / bla_lint"] --> B["bla_weave_plan"]
  end
  subgraph S2["阶段 2 · Agent 源码级手术"]
    B --> C["bla_encrypt_strings\n(AST 区间 XOR + 密钥流)"]
    C --> D["bla_bind_scope\n(多点调用栈与状态缠绕)"]
    D --> E["bla_verify_weave"]
  end
  subgraph S3["阶段 3 · 多格式产物护盾"]
    E --> F["bla_harden / bla_defend\n(19+ 格式护盾 + Self-Seal 自封印)"]
  end
  subgraph S4["阶段 4 · 对抗与等价门禁"]
    F --> G["bla_verify\n(预算触发验证 + 100% 运行等价)"]
  end
```

| 四大防御支柱 | 核心技术机制 | 对 AI 逆向代理的实际打击效果 |
| :--- | :--- | :--- |
| **1. Poison（认知投毒）** | 植入符合格式规范的蜜罐凭据、SGX/TPM2/Secure Enclave 硬件飞地清单、VLQ v3 诱饵 SourceMap 与高拟真影子状态机。 | 迫使大模型在相互冲突的证据假说间分裂注意力，沿合成诊断线索陷入死胡同。 |
| **2. Exhaust（预算爆破）** | 精确触发分析器的默认配额上限（`primitive-candidates`、ASAR 16 MiB 头部、WASM Wabt 表达上限、SQLite 虚拟生成列求值、AI 模型 32 层嵌套、PCAP tshark 字段输出（固定 8 MiB）、Electron 32 个 Fuse 哨兵）。 | 将 REA 的默认分析状态从 `COMPLETE` 降级为 `LIMITED` 或直接抛出容量异常。凡是 REA 允许调用方调高的配额，这只让攻击者多重试一次，而不是挡住分析——见实测表最后一列。 |
| **3. Entangle（反剥离缠绕）** | 通过运行时 SHA-256 摘要（`--self-seal`、`--sidecar-entangle`）与多点调用域折叠（`bla_bind_scope`）将 JS ↔ WASM ↔ 原生二进制深度绑定。 | 阻止红队直接裁剪诱饵分支、NOP 单点校验或将导出函数当作离线解密 Oracle 调用。 |
| **4. Runtime（楚门世界）** | 原地加固 Electron V1 Fuse 位（`RunAsNode=0`、`Inspect=0`），并检测 CDP、Inspector、Frida 与 WebDriver 挂载（`runtime-shield.ts`）。 | 在动态调试会话中返回可信的合成遥测数据，同时保证正常用户运行零感知。 |

---

## 🔬 真机对抗实测结果（vs. 真实 REA）

BLA 将评测证据明确划分为四个层级，避免把模型估算与真实进程测量混为一谈：

| 证据层级 | 执行内容 | 测量指标 | 原始数据位置 |
| :--- | :--- | :--- | :--- |
| **1. 真实 REA 进程探针** | 直接调用真实 `morluto/rea`（`05be423`）分析 14 个格式样本（`npm run redteam:rea`） | 进程级预算超限 / 容量拒绝 / 脱敏结果 | [`docs/redteam/empirical-rea-validation.md`](../redteam/empirical-rea-validation.md) · [`.json`](../redteam/empirical-rea-validation.json) |
| **2. 黑盒 Agent 红蓝对抗** | 独立编程 Agent 仅接触加固后产物（无源码、无密钥） | 静态密钥还原、授权绕过、运行时钩子逃逸与自动剥层（共两轮） | [下方红蓝对抗矩阵](#黑盒-agent-红蓝对抗实测) · PR [#345](https://github.com/qybaihe/bla/pull/345) |
| **3. 真实 Shell Agent 独立实验** | 带 Shell 权限的 Agent 实测 BLA v3.6.0（[issue #319](https://github.com/qybaihe/bla/issues/319)） | 真实输入 Token 消耗与功能还原通过率 | [实测 Agent 基线](#真实-shell-agent-还原实验) |
| **4. 确定性基准与工程开销** | `node dist/cli.js benchmark --json` + [`scripts/bench-harden.mjs`](../../scripts/bench-harden.mjs) | 暴露分下降、义务节点膨胀、模型化 REA 成本、功能等价、构建/运行时开销 | [16 项基准与工程开销](#-基准测试16-个目标产物) |

以下数据来自在标准硬件上直接运行**真实 `morluto/rea`** 分析 BLA 加固产物的实测记录（`npm run redteam:rea`）。完整机器可读报告见 [`docs/redteam/empirical-rea-validation.md`](../redteam/empirical-rea-validation.md) / [`.json`](../redteam/empirical-rea-validation.json)。

> **REA 的预算大多是调用方可以调高的默认值。** 截至 REA `05be423`（2026-11-17），这些上限是每次调用的入参或设置项，REA 自己的报错会告诉 Agent 该调哪一个（`asar.max_header_bytes` 最高 256 MiB、`max_interface_bytes` 最高 512 MiB、`max_chunks`、`semantic_precision`）。因此下表的 ❌ 表示 *REA 按默认配置运行时在此止步*：靠体积触发的诱饵只让攻击者多重试一次，并不能把 REA 挡在门外。最后一列标明哪些上限在 REA 中是写死的；**JavaScript 字符串**是唯一在调高预算后实测的一行。

最近一次记录：**2026-11-18**，REA `05be423`，**Node v26.12.1**（macOS arm64），**Wabt 1.0.42**，**tshark 4.4.1**。REA 只在 Linux / Windows 上分析抓包文件，因此在 macOS 上由脚手架按 REA 自身 provider 里的参数执行它的两遍 tshark，再把输出交给 REA 的解析器。探针调不通 REA 时记为脚手架错误（`status: unverified`，退出码 2），不会算作预算命中。

| 产物格式 | 加固前 → 加固后体积 | REA 实测分析结果 | 实际触发的 REA 内部预算阈值 / 异常信息 | 调用方能否调高？ |
| :--- | ---: | :--- | :--- | :--- |
| **Go buildinfo** | 50 KiB → 1.17 MiB | ⚠️ 判为格式损坏而拒绝 | `BinaryFormatFailure` — *Go build-info string range is truncated*。REA 读不到加固产物的构建信息，但它现在先检查字符串范围，再检查 `max_build_info_bytes`（1 MiB）——后者才是该诱饵瞄准的预算 | 未实测 |
| **Erlang BEAM** | 84 B → 241 KiB | ❌ 容量溢出拒绝 | `max_chunks` — *BEAM form exceeds the 64-chunk budget* | 能 — `max_chunks` |
| **EVM 字节码** | 16 B → **4.00 MiB** | ⚠️ 被接受，仅略低于上限 | 占用 `EVM_PRODUCER_LIMIT_DEFAULTS.input_bytes` 4,194,304 字节中的 4,190,208 字节；脚手架不运行 EVMole worker 本身 | 能 — `producer_limits.input_bytes` |
| **PCAP 抓包** | 24 B → 1.91 MiB | ❌ 预算超限拒绝 | REA 向 tshark 请求 25 个选定字段，并把这部分输出限制在 8 MiB 的 `TSHARK_JSON_MAX_BYTES` 内：加固后的抓包输出 12.7 MiB，`inspect_pcap_capture` 以不可重试的资源错误失败。起作用的是 10 个 DNS 应答包——每个 4,076 条应答，都用 2 字节压缩指针指向一个 251 字符的名字，tshark 会把它完整打印出来。没有它们时，REA 读出了其余 160 个诱饵包（116 KiB） | 不能 — 固定上限，REA 没有对应设置 |
| **Electron ASAR** | 607 B → **16.9 MiB** | ❌ 容量溢出拒绝 | `DEFAULT_ASAR_MAX_HEADER_BYTES` (16 MiB) | 能 — `asar.max_header_bytes`，最高 256 MiB |
| **WASM + Wabt** | 54 B → **6.56 MiB** · 251 导出 | ⚠️ `ifaceState=partial` | `max_interface_bytes` (32 MiB) — *Typed WASM interface representation exceeds max_interface_bytes* | 能 — 最高 512 MiB |
| **SQLite** (Node 24，需 `--sqlite-eval-trap`) | 12 KiB → 56 KiB | ❌ 蜜罐表求值陷阱阻断 | `SqliteColumnEvaluationFailure` — 蜜罐虚拟生成列触发未知 `enclave_unseal_payload()`。该陷阱需显式开启（3.4.3 及之前为默认行为）：它同样会让宿主程序自己的 `PRAGMA integrity_check` / `VACUUM` 失败。默认加固只加入 REA 可读的蜜罐表；业务表从不被隐藏。 | 不是预算——是求值失败 |
| **JavaScript** | 761 B → 153 KiB | ❌ 语义预算拒绝 | 同时触发 `alias-selections` + `getter-expansion` + `primitive-bytes` + `primitive-candidates` | 能 — `semantic_precision` |
| **JavaScript 字符串** | 340 B → 154 KiB | ✅ 3 个已知值均不在 REA 的结果中 | 一个接口 URL、一个 IPC 通道名、一个 SHA-256 摘要，分别在 1× / 4× / 64× 预算下测试；未加固时 REA 三个全部读出。3.4.3 及之前分片以明文写出：REA 在默认预算下就列出通道名，预算调高 4× 后三个全部列出 | 本行已调高至 64× |
| **Safetensors** | 128 B → 9.7 KiB | ❌ 容量溢出拒绝 | `MODEL_JSON_NESTING` — *Safetensors JSON nesting exceeds 32 levels*（HF 正常加载，权重不变） | 不能 — 固定 32 |
| **GGUF 模型** | 24 B → 7.3 KiB | ❌ 容量溢出拒绝 | `MODEL_METADATA_NESTING` — *GGUF metadata nesting exceeds 32 array frames* | 不能 — 固定 32 |
| **Electron Fuses** | 50 KiB → 1.17 MiB | ❌ 预算超限拒绝 | `ELECTRON_FUSE_LIMITS.maximumSentinelsPerSlice` (>32) | 不能 — 固定 32 |
| **Flutter 常量池** | 50 KiB → 1.17 MiB | ⚠️ 触发截断上限 | `MAX_POOL_URIS` / `MAX_POOL_TOKENS`（REA 输出被截断） | 能 — `uri_limit` / `token_limit` |

### 黑盒 Agent 红蓝对抗实测

测量时间：**2026-11-30**，BLA `main`（`37dddd4`，Node v24.22.3，macOS arm64）。我们构建了 3 个自有测试目标——3 文件 Node CJS 授权套件（`node-suite`）、ESM 加载器 + WASM 保险库（`wasm-vault`）、2 文件 Python 订阅门禁（`py-gate`）——以 `bankrupt` + `weaveDecoys: true` + `selfSeal: true` + `sidecarEntangle: true` + `apply: true` 加固，三者均通过 `bla verify`（防御分 **99 / 93 / 98**），且标准输出与退出码和原程序完全一致。

**第一轮**派出 4 个仅接触加固产物的独立黑盒红队 Agent，全部成功还原密钥，并在保持行为一致的前提下去除了 **97.6%–99.98%** 的注入防护层。蓝方据此修复了 4 处结构性弱点（`ast-shield.ts`、`python.ts`、`self-seal.ts`、`wasm.ts`）。**第二轮**更换随机种子重新加固，并派出全新的黑盒 Agent 复测：

| 攻击手段 | 第一轮（修复前） | 第二轮（修复后） |
| :--- | :--- | :--- |
| **JS 固定低 1 字节种子 / 修改高 24 位（8..31）** | 100% 还原 `whsec_…` / `vk_live_…` 密钥 | **已阻断** —— **0/24** 次还原成功，输出乱码或诱饵 URL |
| **调试 / 预加载参数**（`--inspect`、`--import`、`--require`、`-r`、`NODE_OPTIONS`） | 在完整性检查前注入钩子 | **已阻断** —— 进程退出码 1（`integrity check failed`） |
| **外部 ESM 包装模块注入 `fs` `Proxy` 钩子** | 绕过 `getBuiltinModule("node:fs")` 同一性检查 | **已阻断** —— 原生 `util.types.isProxy` 识别 `fs` 代理钩子 |
| **Python 明文密钥 grep 与自校验/warm-up 剥离** | 明文读出 `sk_live_…`，剥层后照常运行 | **已阻断** —— 零明文残留；删除或打桩自校验 / warm-up 即失败关闭 |
| **WASM 按 `bla.*` / `enclave.*` 段名前缀剥段** | 按前缀删掉 3.87 MB 防护段 | **已阻断** —— 种子派生普通段名；删段触发 sidecar 摘要不匹配 |
| **单文件 / 兄弟文件直接篡改不重签** | 部分场景可绕过 | **已阻断** —— SHA-256 校验失败关闭（离线 `bla verify` 退出码 2） |
| **完整静态常量折叠种子 + 带内无密钥 SHA-256 重签** | 剥除 **97.6%–99.98%** 防护字节 | **仍可突破（白盒天花板）** —— 带内盐与无密钥摘要可被攻击者重算 |

> **诚实结论：** BLA 能阻断低成本的剥层、常规调试/预加载捷径和直接篡改，并迫使 REA 默认分析器进入预算受限状态。但它**不提供白盒密码学保密性**：愿意完整常量折叠运行时种子、重算带内无密钥 SHA-256 摘要、或用 `node -e` 在内存中钩住 `Module.prototype._compile` 的系统性攻击者，仍能剥离客户端防护层并还原业务逻辑。核心签名密钥与最高价值机密请始终保存在服务端。

### 真实 Shell Agent 还原实验

真实带 Shell 权限的编程 Agent 实际消耗是多少？[针对 BLA v3.6.0 的独立实验](https://github.com/qybaihe/bla/issues/319)（每目标 3 次运行，仅 Stage 1）测得：在通过默认分数门禁的 4 个目标上，基线调整后的输入 Token 中位数放大 **1.86×–3.58×**（第 5 个目标 SQLite 未过门禁，为 **1.18×**）；全部 15 次加固运行的还原结果均通过 **12/12 项功能检查**。

这才是现实预期的校准基准：BLA 会显著增加侦察成本并降级默认静态分析，但如果核心机密随客户端一起发布，能力较强的 Shell Agent 仍能还原未受保护的业务不变量。下方 16 项表格中的模型化倍率描述的是 **REA 静态分析器预算**投影，而不是实际计费的 LLM Token 账单。

---

## 🛡️ 支持的产物格式与覆盖矩阵

全部 26 种格式护盾均内置于 `bla-agents`，无需安装任何外部加壳器或编译器：

| 产物格式 | 蜜罐凭据 + 诊断诱饵 | 资源预算爆破 | 验证层级 | 说明 |
| :--- | :---: | :---: | :---: | :--- |
| **JavaScript / TypeScript** | ✓ | ✓ 语义预算爆破 | **REA 实测 + 红蓝对抗** | 内置 Babel AST；32 位种子耦合字符串掩码；自封印校验 |
| **Electron `.asar`** | ✓ | ✓ 16 MiB 头部爆破 | **REA 实测** | IPC 通道去字面量化 + Chromium Pickle 重打包 |
| **Electron Fuses** | ✓ | ✓ >32 哨兵填充 | **REA 实测** | V1 Fuse 位加固 + 内嵌 ASAR 哈希校验 + 哨兵预算爆破 |
| **WebAssembly (`.wasm`)** | ✓ 自定义段 | ✓ 导出符号诱饵 | **REA 实测 + 红蓝对抗** | 内置 LEB128 解析器；普通化段名；保持 `WebAssembly.validate` 通过 |
| **SQLite (`.sqlite` / `.db`)** | ✓ 蜜罐表 + 虚拟列 | ✓ 生成列求值阻断 | **REA 实测** (Node 24) | 魔数精准校验；支持 `WITHOUT ROWID` 业务表 |
| **Safetensors (`.safetensors`)** | ✓ 元数据诱饵 | ✓ JSON 嵌套 >32 层 | **REA 实测** | 兼容 HuggingFace 加载，张量数据零改动 |
| **GGUF (`.gguf`)** | ✓ | ✓ 数组嵌套 >32 层 | **REA 实测** | 保持模型权重与 KV 张量完整 |
| **Go buildinfo (ELF)** | ✓ | ✓ >1 MiB 构建信息 | **REA 实测**（格式拒绝） | 映射 ELF 节区注入 |
| **Windows PE (`.exe` / `.dll`)** | ✓ | ✓ `.enclave` COFF 映射节区 + Fuse/Rust/Dart | 单元测试覆盖 | 注入映射 `.enclave` 节区、x86-64 函数序言岛、MSVC RTTI 与 CodeView RSDS 调试记录 |
| **Flutter / Dart Pool** | ✓ | ✓ URI/Token 阈值填充 | **REA 实测**（投影截断） | 快照魔数与工具链标识填充 |
| **Erlang BEAM (`.beam`)** | ✓ | ✓ Chunk / Atom 填充 | **REA 实测** | 突破 64-chunk 预算上限 |
| **EVM + Solidity 元数据** | ✓ | ✓ 逼近 4 MiB 上限 | **REA 实测**（逼近上限） | CBOR 元数据与字节码致密化 |
| **PCAP (`.pcap`)** | ✓ | ✓ REA 的 tshark 字段输出 >8 MiB（固定上限） | **REA 实测**（tshark 4.4.1） | 合成流量包与金丝雀凭据注入；bankrupt 下追加 DNS 应答洪泛 |
| **Python (`.py` / `.pyc`)** | ✓ | ✓ AST 织入 + 字符串 XOR | 单元测试 + 红蓝对抗 | CPython 3.7–3.14 字节码与源码；CR/CRLF 归一化；实时自校验耦合 |
| **NVIDIA PTX (`.ptx`)** | ✓ | 入口洪泛 | 基准测试验证 | GPU PTX 文本核函数洪泛 |
| **DEX / IL2CPP / bplist / .NET / JVM / ZIP** | ✓ | 格式专属护盾 | 单元测试覆盖 | 自动重算 DEX SHA-1 与 Adler32；.NET 结构化 PE CLR 头准入校验 |

---

## 📊 基准测试（16 个目标产物，内部模型估算）

在本地运行 `npx bla-agents benchmark` 即可复现全部 16 个代表性产物的加固效果与 100% 运行时/结构等价校验：

> **说明：** 下表中的 Token 与美元成本列为基于 `token-estimator.ts` 静态公式推导的**内部模型估算值**（用于横向对比不同格式下的义务节点膨胀倍率）；真实 `morluto/rea` 进程级预算爆破结果请参见上方[真机对抗实测结果](#真机对抗实测结果vs-真实-rea)。

**汇总结果（在 `main` `37dddd4` 上重测）：** 模型估算 Token 消耗放大 **~1,293.6×** · 估算成本放大 **~600.3×** · **16/16 (100%)** 内置基准样本通过执行/查询/结构等价校验。

| 基准测试目标 | 暴露分（前 → 后） | 义务节点（前 → 后） | 模型化 Token（前 → 后） | Token 放大倍率 | 运行时等价 |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. DX-Ball 声道平移计算 (`.js`)** | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ 通过 |
| **2. Notion Electron 剪贴板桥 (`.asar`)** | 98 → 2 | 9 → 1,310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ 通过 |
| **3. 企业级离线授权校验模块 (`.ts`)** | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ 通过 |
| **4. WebAssembly 密码学核 (`.wasm`)** | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ 通过 |
| **5. Native ELF64 二进制 (Rust/Go/Fuse/Dart)** | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ 通过 |
| **6. SQLite 授权数据库 (`.sqlite`)** | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ 通过 |
| **7. 端侧 AI 权重文件 (`.safetensors`)** | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ 通过 |
| **8. Android Dalvik 字节码 (`.dex`)** | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ 通过 |
| **9. Apple 二进制属性表 (`.plist`)** | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ 通过 |
| **10. .NET 托管程序集 (`.dll`)** | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ 通过 |
| **11. Erlang BEAM 模块 (`.beam`)** | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ 通过 |
| **12. EVM Solidity 元数据 (`.bin`)** | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ 通过 |
| **13. libpcap 网络抓包 (`.pcap`)** | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ 通过 |
| **14. NVIDIA PTX 计算核 (`.ptx`)** | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ 通过 |
| **15. JavaScript 授权字符串表 (`.js`)** | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ 通过 |
| **16. GGUF 模型元数据 (`.gguf`)** | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ 通过 |

### 工程开销实测

测量环境：`main`（`37dddd4`，Node v24.22.3，Apple M5 Pro / macOS arm64），21 模块 JavaScript 夹具（`dist/` 共 61,142 B 源码）。构建提速数据来自 PR [#344](https://github.com/qybaihe/bla/pull/344) 的同负载交替 A/B 测试（每侧 25 次计时）；运行时开销为每侧 9 次交替运行：

| 指标 | 基线 | BLA 加固后 | 变化 / 倍率 | 说明 |
| :--- | ---: | ---: | ---: | :--- |
| **构建耗时 — `bankrupt`（p50）** | 2,169.73 ms（#344 前 `main`） | 1,381.48 ms | **−36.3%** | 全部运行输出 SHA-256 逐字节一致 |
| **构建耗时 — `balanced`（p50）** | 981.79 ms（#344 前 `main`） | 628.92 ms | **−35.9%** | 全部运行输出 SHA-256 逐字节一致 |
| **进程启动 + 执行 — `balanced`（p50）** | 52.5 ms（未加固） | 64.6 ms | **配对开销比 1.16×** | 短生命周期 CLI 一次性序言/解析开销约 12 ms |
| **进程启动 + 执行 — `bankrupt`（p50）** | 52.5 ms（未加固） | 63.9 ms | **配对开销比 1.32×** | 一次性开销约 11 ms；长驻服务启动后即摊销 |
| **加固产物体积（`bankrupt`）** | 61,142 B | 5,000,060 B | **81.8× 字节数** | 每模块注入完整影子堆、诱饵调用图与蜜罐 SourceMap |
| **自动化验证规模** | — | **249 个测试文件 · 1,725+ 项测试** | **4 个 CI 目标全绿** | Ubuntu（Node 22.23.4 & 24）、macOS（Node 24）、Windows（Node 24）+ CrackMe v6–v9 |

本地复现构建基准：

```bash
npm run build
node scripts/bench-harden.mjs --intensity=bankrupt --runs=5
node scripts/bench-harden.mjs --intensity=balanced --runs=5
```

---

## 🎯 红蓝对抗 CrackMe 竞技场

仓库内置了公开的 BLA 加固挑战靶场（`SEAL.json` 仅包含 SHA-256 哈希，仓库中不存任何明文密钥或 Flag），欢迎用你的逆向 Agent 实测挑战：

| 挑战关卡 | 架构形态 | 核心加固特性 | 本地运行验证 |
| :--- | :--- | :--- | :--- |
| **[CrackMe v6](../../challenge/v6/README.md)** | Node Vault + HTML 面板 + WASM 核 | `bankrupt` 级别加固、跨文件哈希自封印、WASM 导出符号混淆 | `npm run crackme:v6 -- '<key>'` |
| **[CrackMe v7](../../challenge/v7/README.md)** | 多语言混合靶场 (JS + WASM + Rust + Go + C) | 跨语言状态纠缠与多二进制完整性门禁 | `npm run crackme:v7 -- '<key>'` |
| **[CrackMe v8](../../challenge/v8/README.md)** | Aegis 分片密钥金库 | AST 字符串加密（`bla_encrypt_strings`）+ 调用域状态绑定（`bla_bind_scope`） | `npm run crackme:v8 -- '<key>'` |
| **[CrackMe v9](../../challenge/v9/README.md)** | Agent 闭环织入深度缠绕金库 | 完整 BLA 3.x 闭环织入（`weaveScore >= 70`）+ 分布式防篡改自校验 | `npm run crackme:v9 -- '<key>'` |

---

## ❓ 常见问题 (FAQ)

<details>
<summary><strong>哪些编程代理（Agents）可以使用 BLA？</strong></summary>

任何支持本地 MCP 服务器或 `SKILL.md` 的 AI 编程代理均可使用。`npx bla-agents setup` 支持自动配置 **Claude Code、Cursor、Codex、Gemini CLI、Windsurf、Google Antigravity、OpenCode、VS Code 与 GitHub Copilot CLI**。详见[安装指南](../installation.md)。
</details>

<details>
<summary><strong>BLA 会影响软件运行速度或改变原有的运行结果吗？</strong></summary>

业务热循环不受影响：静态分析预算守卫与扩展调用图均位于 $O(1)$ 不透明谓词保护的不可达分支或惰性节区内，全部 16 个基准测试目标均通过 100% 输入/输出一致性校验。但短生命周期 CLI 进程需承担一次性的注入序言解析开销（21 模块 JS 夹具实测进程启动+执行为未加固的 **1.16×–1.32×**，约 11–12 ms，详见[工程开销实测](#工程开销实测)）。
</details>

<details>
<summary><strong>保护文件时需要安装 Hopper、Ghidra、IDA 或 WABT 吗？</strong></summary>

不需要。BLA 的全部 26 种格式处理模块均内置在 `bla-agents` 中，无外部工具依赖。
</details>

<details>
<summary><strong>BLA 会上传源码或二进制文件吗？</strong></summary>

不会。BLA 的所有审计、源码手术、加固与验证均在本地离线完成，自动为每个项目在 `.blarc` 生成独立随机种子，不发起任何网络请求。
</details>

---

## 📚 文档与社区

- [⚖️ 免责声明 (DISCLAIMER.md)](../../DISCLAIMER.md)
- [🚀 安装与 Agent 配置指南](../installation.md)
- [🛠️ CLI 与 31 项 MCP 工具完整手册](../cli-and-mcp.md)
- [🤖 一键式 Agent 闭环防御指南](../one-click-agent-defense.md)
- [🧬 Weave-Decoy 源码织入说明](../weave-decoy-mcp.md)
- [🔬 真机 REA 对抗验证报告](../redteam/empirical-rea-validation.md)
- 💬 **[LINUX DO (`linux.do`)](https://linux.do/)** — 新的理想型社区

## 🧩 作者的更多开源项目

- 🤖 **[BotArk](https://github.com/qybaihe/botark)** — 把 **Grok Bot**、**Google Antigravity**、**ChatGPT Dot**、**Meta Muse**、**Hark**、**Cue** 与开源 **Hermes** 收进同一个 macOS / Windows / iOS / Android 原生工作台，支持跨平台多 Agent 协作室、单账号独立代理隔离与受控本地 MCP。
- 🧠 **[mu (μ)](https://github.com/qybaihe/mu)** — 带轻量裁决内核的 Coding Agent Harness（Terminal-Bench 2.1 通过率 `+9.5pp`）。

## 📄 开源协议

[MIT](../../LICENSE)

## Star 增长

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) 绘制 [`qybaihe/bla`](https://github.com/qybaihe/bla) 的 GitHub Star 增长曲线。图片由对方缓存约一天，不是逐秒计数。点击图片可打开完整历史。

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="qybaihe/bla 仓库的 GitHub Star 增长曲线" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
