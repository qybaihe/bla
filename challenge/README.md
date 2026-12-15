# BLA CrackMe

BLA 对外发布的逆向 / 防护挑战。当前主挑战是 **v9 Sovereign（BLA 3.0）**。

## v9 — Sovereign（当前 · BLA 3.0）

多语言产品 entitlement 门禁（`license.cjs` + `core.wasm` + `panel.html` + `policy.py` + 受保护 `seal.json`），经 **BLA 3.0 四阶段 Agent 主导加固剧本**（`bla_lint` → `bla_weave_plan` → `bla_verify_weave` 100/100 → `bla_harden --weave-decoys --self-seal --sidecar-entangle`，无 `--allow-*`）硬化后发布。
闭合了 v8 遗留的 `seal.json` 数据 sidecar 未覆盖缺口，并强制通过编译前/加固后 `weaveScore: 100` 与 `integrityCoverageSelfVerified: true`。

```bash
npm run crackme:v9 -- '<16-char-key>'
```

设计说明：[`v9/DESIGN.md`](./v9/DESIGN.md) · 承诺摘要：[`v9/SEAL.json`](./v9/SEAL.json)

## 历史

| 版本 | 状态 | 实际构建引擎与说明 |
|---|---|---|
| v9 Sovereign | **当前** | **bla-agents 3.0.0**（`2c5ea50`）+ 四阶段 Agent 织入（`weaveScore: 100`）+ `sidecar_entangle` + 受保护 `seal.json` |
| v8 Aegis | 快照 | `challenge/v8/`，**bla-agents 2.0.0**（`2dc4eea`）+ R1–R12 配方；unlock-in-WASM |
| v7 Meridian | 快照 | `challenge/v7/`，**bla-agents 1.6.1**（`e621d8e`），明文在私有 store |
| v6 Harden-Native | 快照 | `challenge/v6/`，**bla-agents 1.6.0**（`171e67e`），教学用 lane / preserve-exports |
| v6-tiered-protect | 归档 | `challenge/archive/v6-tiered-protect/`（#38） |
| v5.2 | 归档 | `challenge/archive/v5/` |

> 版本说明：各版本 `SEAL.json` 的 `blaVersion` 与 `builtWithCommit` 记录的是**实际产出 `hardened/` 字节**的引擎版本与提交。正式发布包的重构建需要维护者持有的私有 `CRACKME_V*_KEY` / `CRACKME_V*_FLAG`，因此 `scripts/sync-version.mjs` 在版本号升级时不会改写未重构建挑战的 `blaVersion`。
