# BLA state of the project

**Version:** 3.17.0 (`package.json` ↔ `src/identity.ts`, verified by build; see `CHANGELOG.md`)  
**Status:** CI matrix runs typecheck, build, tests and the benchmark on ubuntu / macos / windows with Node 24, plus ubuntu on the pinned engines floor Node 22.23.4. Windows checkouts keep `challenge/**` LF via `.gitattributes` so the CrackMe seals verify.  
**Publishing:** tagged releases (`git tag bla-agents-<version>`) plus GitHub Releases. The release workflow can also publish the packed tarball to npm with provenance when `NPM_TOKEN`/OIDC is configured; a release cut may intentionally skip the npm step (see `CHANGELOG.md`).

## One-sentence usage

```bash
npx bla-agents setup -y    # register MCP + skill (default verb: bla_harden)
bla harden .               # or tell your agent: "Harden my software against REA"
```

Also: `bla_harden` MCP tool with `{ "directory": "." }`.

## What BLA covers

| Format | Canary + diagnostic + exhaustion | Empirical vs real REA | Notes |
|--------|----------------------------------|------------------------|-------|
| JavaScript / TypeScript | ✓ | **verified** — real REA `resourceLimits` (alias/getter/primitive) + anti-strip | AST + semantic budgets |
| Electron ASAR | ✓ | **verified** — `DEFAULT_ASAR_MAX_HEADER_BYTES` | |
| WebAssembly | ✓ export decoys | **verified** — Wabt `WASM_INTERFACE_REPRESENTATION_BYTES` / partial | needs Wabt for REA path |
| Python `.py` / `.pyc` | ✓ | designed-for | `.py` AST weave + `.pyc` remmarshal `co_consts` CODE weave when `weave_decoys` |
| Native ELF (Go/Flutter/Electron fuses) | ✓ | **verified** — `MAX_BUILD_INFO_BYTES`, pool URIs/tokens, fuse sentinels | |
| SQLite | ✓ honey tables; eval-trap columns opt-in (`--sqlite-eval-trap`) | **verified** on Node 24 with the eval trap — `SqliteColumnEvaluationFailure`; Node 22 soft `capability_gated` | default output is decoys only and stays usable (`integrity_check`, `VACUUM`); application tables are never hidden |
| Safetensors | ✓ nesting breaker | **verified** — `MODEL_JSON_NESTING` (HF-loadable) | |
| GGUF | ✓ | **verified** — `MODEL_METADATA_NESTING` | |
| Erlang BEAM | ✓ | **verified** — `max_chunks` | |
| EVM bytecode | ✓ | **verified** — `EVM_INTERFACE_LIMITS.inputBytes` | |
| PCAP | ✓ | **verified** — `TSHARK_JSON_MAX_BYTES` (needs tshark) | |
| GPU PTX | ✓ canary/exhaustion | soft — REA still `after=ok` | densifies but no hard budget trip |
| DEX / IL2CPP / bplist / .NET / JVM / ZIP / **Android R8+JNI** | ✓ | designed-for (R8/JNI new in 1.4.6) | signed APK refused (by design); unsigned APK gets mapping.txt + decoy JNI .so |
| Firmware UF2 | ✓ canary/exhaustion | designed-for — counters REA #8230 (not-main-flash / file-container decoys) | added in 1.6.2 |
| SPIR-V / CUDA / AMD GPU objects | — | **skipped** | no stable REA analyzer / not in scope yet |

**Designed-for but not empirically verified here** (need native tooling on the REA side): Ghidra, Frida, LLDB, Rizin, JADX.

## Empirical red-team headlines (`npm run redteam:rea`)

Commodity hardware, sibling REA, Node 24.22.1 + Wabt 1.0.42 + tshark:

| Format | Before → after | REA budget / error |
|--------|----------------|--------------------|
| Go buildinfo | 51 339 → 1 214 706 B | `MAX_BUILD_INFO_BYTES` |
| Flutter pool | same ELF plant | `MAX_POOL_URIS` / `MAX_POOL_TOKENS` |
| BEAM | 84 → 267 876 B | `max_chunks` |
| EVM | 16 → 4 190 208 B | `EVM_INTERFACE_LIMITS.inputBytes` |
| PCAP | 24 → 1 348 012 B | `TSHARK_JSON_MAX_BYTES` |
| Safetensors | 128 → 10 328 B | `MODEL_JSON_NESTING` |
| GGUF | 24 → 7 840 B | `MODEL_METADATA_NESTING` |
| ASAR | 607 → 17 752 989 B | `DEFAULT_ASAR_MAX_HEADER_BYTES` |
| WASM | 54 → 6 878 763 B | `WASM_INTERFACE_REPRESENTATION_BYTES` |
| SQLite (N24) | 12 288 → 57 344 B | `SqliteColumnEvaluationFailure` |
| Electron fuses | same ELF plant | `maximumSentinelsPerSlice` |
| JavaScript | 761 → 116 210 B | `alias-selections`+`getter-expansion`+`primitive-bytes`+`primitive-candidates` |
| GPU PTX | 91 → 26 424 B | still soft (`after=ok`) |

`npm run verify:rea` — catalog **drift harness only** (80 checks). Not protection proof.
`npm run redteam:rea` — **only** authoritative evidence (real in-process REA exceptions).

### REA 7.x upstream watch-items (honesty note, verified 2026-12-24 against tip `dc5ba7664`)

- **Declined upstream:** `morluto/rea#9317` ("[Design] Add bypass for BLA") was closed as `not_planned` (2026-11-15) and `#9484` (inspect tensor facts past opaque metadata nesting) was closed unmerged (2026-12-14). REA core does not ship a BLA bypass; static de-blinding pressure comes from third-party tools, so BLA's defense is seed-derived, non-greppable output rather than fixed markers.
- **Shipped in REA 7.0.0–7.2.0 (catalogued as honesty-only, non-plantable):** `#14153` gives each JS member-mutation query its own budget (`alias_selections × 8` = 4,096 by default) and answers over-budget queries with a site-less whole-object escape (`partial` coverage) instead of refusing the source; `#14650` adds the session-settable `artifact.member_count` archive member budget (default 100,000); `#17010` (7.2.0) adds a generic printable-strings lister that makes any fixed `[BLA-*]` marker trivially greppable inside REA itself.
- **Open watch-items (unmerged as of 2026-12-24):** `#9337` (deterministic primitive-candidate sampling past the candidate budget), `#9307` (reviewed retire disposition / `obligation-overgeneration` limitation), and `#10558` (`antidote` / `canonicalize_artifact`). If merged, each would narrow a specific size- or candidate-budget plant; track them and keep reporting modeled vs. metered results separately.

## Benchmark (internal estimates)

16-target Counter-REA showcase: **~1,293.6×** token amplification, **~600.3×** cost, **all fixture checks passed** (format-specific execution, query, or structural checks; not every check is an executable equivalence test). Numbers are **internal model estimates**, not empirical REA process measurements. Do not cite as red-team proof.

## Dogfood (local user journey)

Outside the repo, `npm pack` → install tarball → isolated `HOME`:

1. `npx bla-agents setup -y --client cursor` → APPLIED; skill default verb `bla_harden`
2. `bla harden .` → discovered **10** artifacts (dist/* + root `tools.py` / `local.sqlite`), hardened **10/10**, doctor **HEALTHY**
3. Hardened JS/WASM/SQLite/Safetensors/ELF/ASAR/Python remain valid and runtime-equivalent
4. MCP `tools/list` includes `bla_harden`; `tools/call bla_harden` succeeds

## Done this critique pass

- Anti-strip / realistic identifiers + CF entanglement (JS AST)
- Orders-of-magnitude tarpit scaling (not keyed to exact REA consts)
- `redteam:rea` as sole authoritative evidence; `verify:rea` demoted
- Honest docs separation verified / designed-for / skipped

## Nightly progress (2026-10-28 Asia/Shanghai)

- Pulled both repos. REA delta since last local tip: **325 commits** on `main`
  (dd7a2da5b → 0cd7ef456). Headline new analyzers: Android R8/ProGuard mapping
  (#7456), JNI native-declaration ↔ `.so` export linking (#7472), manifest
  component declarations (#7379). Most other delta is evidence/contract refactors.
- Shipped **v1.4.6** counter: `android-r8.ts` + unsigned-APK wiring + identity
  constants + `verify:rea` drift entries.

## Red-blue packaging gates (R1–R12 → 2.0)

Unified `bla lint` / MCP `bla_lint` (`bla-packaging-gates/v1`) aggregates every bankrupt refuse lint from red-blue rounds 1–7; R8–R12 SHA-256 KDF / commitment-outside-XOR / arity+export hygiene live as Skill recipes + WASM protect defaults. Honesty residual: full WASM RE + online/SMT — **not** a new refuse lint. Skill **v2.0.0**. Shipped as **bla-agents 2.0.0** (PR #77).

## Agent-Driven Hardening 3.0 & CrackMe v9 Sovereign (2026-11-06)

- **CrackMe v9 Sovereign (`challenge/v9`):** flagship BLA 3.0 polyglot challenge (`license.cjs` + `core.wasm.gz` + `panel.html` + `policy.py` + covered `seal.json`). Built via the 4-Stage Playbook (`weaveDecoys: true`, `selfSeal: true`, `sidecarEntangle: true`, `weaveScore: 100`, `integrityCoverageSelfVerified: true`, `encryptStrings`). Closes the v8 uncovered `seal.json` data-sidecar residual (`EXPECTED_SEAL_SHA256`; source `loadSeal` fail-closed on DELETE as of 2026-11-10) and binds Python/HTML/WASM siblings so modifying or deleting covered siblings hard-fails at runtime. Published hardened needs release-secret rebuild to pick up the seal-delete fix.
- **AST-level Surgical Weave Workorders (`bla_weave_plan`):** extracts `surgicalWorkorder` (`entryFunctions`, `sharedStateSlots`, `branchCandidates`, `suggestedIdentifierStems`, `agentRewriteRecipe`), `siblingEntanglementCandidates`, and the 4-Stage `agentPlaybook` so host coding agents can weave domain-plausible shadow business logic into source before post-build exhaustion hardening.
- **Structural Weave Verifier (`bla_verify_weave` / CLI `bla verify-weave`):** evaluates JS/TS/Python sources against all 7 `WEAVE_ACCEPTANCE_TESTS` (`bla-weave-verify/v1`), computing `weaveScore` and returning actionable `agentActions` for autonomous Agent self-repair.
- **Autonomous Gate & Verification Remediation (`bla_lint` + `bla_verify`):** `bla_lint` now returns structured `remediationPlan` recipes (`owner`, `sourceRefactorRecipe`, `recommendedMcpTool`) for every packaging gate; `bla_verify` returns `agentActions` whenever checks fail or `defenseScore` soft-caps apply.
- **Skill Guide v3.0.0:** complete 4-Stage Agent-Driven Hardening Playbook (`Stage 1 Recon & Gates → Stage 2 Agent Source Surgery → Stage 3 Build & Exhaustion Harden → Stage 4 Equivalence & Weave Verification`).

## Post-2.0 continuous hardening (2026-11-06)

CrackMe v8 red team (round-20261106): **NO PRIZE** — key/FLAG not recovered; `redteam:rea` **unverified** (REA dist absent). Prior closed: public-seed KP / `keySha256` (#83), entry self-digest paper coverage (#87). **New exposure closed (#95):** deleting an expected self-seal sibling soft-folded `missing:` and skipped hard-fail — now throws `integrity check failed` when `hardFailOnSiblingMismatch`. Sidecar JS strip⇒fail vertical slice in flight (#93). Residual: unhardened `seal.json` data sidecar not covered (not a prize); bankrupt `plaintext-secret` lint decoy FPs. Shipped `challenge/v8` may predate some fixes (rebuild needs release secrets).

## Post-2.0 continuous hardening (2026-11-10)

CrackMe v9 Sovereign red team (round-20261110): **NO PRIZE** — key/FLAG not recovered; `redteam:rea` **unverified** (REA dist absent on box). Public SEAL/seed/`keySha256` still closed. **New exposure (host, not engine):** `license.cjs` `loadSeal()` soft-folded `seal.json` **DELETE** to `[license] DENIED` (ENOENT missed the `/integrity/` rethrow), contradicting DESIGN claims that deleting the covered sidecar hard-fails. Source fix: `loadSeal` throws `integrity check failed: seal.json missing`. Skill B: pinned digests fail-closed on absence. **Published `challenge/v9/hardened` still carries the pre-fix soft-fold until maintainer rebuild with `CRACKME_V9_KEY`/`FLAG`.** v8 shipped artifact may still soft-fold missing siblings (predates #95). Residual: bankrupt `plaintext-secret` lint decoy FPs.

## Nightly roadmap remaining

1. ~~**Self-seal / defenseScore honesty (#40)**~~ — landed soft-caps + opt-in `--self-seal` / MCP `self_seal` / `.blarc selfSeal` (batch 2026-11-02). Remaining: deeper onefile/peel score model.
2. **Sidecar entry entanglement** — JS strip⇒fail landed 2026-11-05; Python preamble landed 2026-11-06 nightly; WASM `bla.sidecar.v1` custom-section + host verify landed 2026-11-07 nightly; Bun `.bla-sidecar.v1.json` companion + defenseScore `sidecar-entangle-not-enabled` gap landed 2026-11-08 nightly; ASAR `.bla/sidecar.v1.json` archive-note landed 2026-11-09 nightly; ASAR main JS preamble landed 2026-11-10 nightly; `.pyc` TYPE_ASCII marshal trailer (host verify) landed 2026-11-11 nightly — **2026-11-12 honesty:** do not record `pyc-sidecar-entangle` / do not clear the strip⇒fail defenseScore gap until an import-time hook lands (`pyc-sidecar-host-verify-only`); GGUF STRING metadata note landed 2026-11-12 (`gguf-sidecar-host-verify-only`); Safetensors `__metadata__` note landed 2026-11-13 (`safetensors-sidecar-host-verify-only`, 3.3.0); DEX string-pool note landed 2026-11-13 nightly (`dex-sidecar-host-verify-only`, 3.3.1); SQLite schema-comment / reserved-VIEW note landed 2026-11-14 nightly (`sqlite-sidecar-host-verify-only`). Optional JS-loader hook (`generateSidecarWasmLoaderSnippet` / `prependWasmSidecarLoaderHook` / `entangleWasmLoaderWithSidecars`) landed 2026-11-15 nightly, auto-wired 2026-11-16 into a same-directory Node CJS loader, and extended 2026-11-17 to a same-directory Node ESM loader whose static `import` / `export-from` specifiers are Node builtins only (`detectWasmJsLoaderCarrier` / `esmStaticImportsAreNodeBuiltinsOnly`; `carrier: "module"`); vector `wasm-sidecar-entangle` is recorded and `wasm-sidecar-host-verify-only` is cleared only when that hook was actually written. **2026-11-16 honesty:** ESM static `import` / `export-from` of *user* modules evaluate before the prepended sidecar/self-seal IIFE; annotate `esm-import-hoist-before-hooks` (soft-cap 93) and do not claim process-start for the hoisted graph. **2026-11-17 honesty:** Node builtin-only imports (e.g. `node:fs`) are not a user hoisted graph. Optional `.pyc` import-time hook (`generateSidecarPycLoaderSnippet` / `prependPycSidecarLoaderHook` / `entanglePycLoaderWithSidecars`) landed 2026-11-18 nightly and is auto-wired into a same-directory (or parent-of-`__pycache__`) Python loader named `loader.py`, `__init__.py`, or `__main__.py` that already mentions the module or `.pyc` basename (`selectPythonPycLoader` / `discoverPythonPycLoader` / `isSafePythonPycLoader` / `isPycSidecarLoaderHookWired`; `protectTarget` + `hardenProject` post-pass). The hook never rewrites the `.pyc` (marshal layout, `co_filename` / `co_name`, PEP 552 hash header, and `co_consts` weaves stay untouched) and never targets the `.py` source of the `.pyc`, test files, or already-entangled entries. Vector `pyc-sidecar-entangle` is recorded and `pyc-sidecar-host-verify-only` is cleared only when that hook was actually written. Default OFF via existing `sidecarEntangle`. Optional GGUF load-time hook (`generateSidecarGgufLoaderSnippet` / `prependGgufSidecarLoaderHook` / `entangleGgufLoaderWithSidecars`) landed 2026-11-19 nightly and is auto-wired into a same-directory Python loader named `loader.py`, `__init__.py`, or `__main__.py` that already mentions the `.gguf` basename (`selectPythonGgufLoader` / `discoverPythonGgufLoader` / `isSafePythonGgufLoader` / `isGgufSidecarLoaderHookWired`; `protectTarget` + `hardenProject` post-pass). The hook never rewrites tensor infos, relative tensor offsets, or tensor bytes. Vector `gguf-sidecar-entangle` is recorded and `gguf-sidecar-host-verify-only` is cleared only when that hook was actually written. Optional Safetensors load-time hook (`generateSidecarSafetensorsLoaderSnippet` / `prependSafetensorsSidecarLoaderHook` / `entangleSafetensorsLoaderWithSidecars`) landed 2026-11-20 nightly and is auto-wired into a same-directory Python loader named `loader.py`, `__init__.py`, or `__main__.py` that already mentions the `.safetensors` basename (`selectPythonSafetensorsLoader` / `discoverPythonSafetensorsLoader` / `isSafePythonSafetensorsLoader` / `isSafetensorsSidecarLoaderHookWired`; `protectTarget` + `hardenProject` post-pass). The hook never rewrites the `.safetensors` artifact (header JSON tensor descriptors, `data_offsets`, dtype, and tensor bytes stay bit-exact; the existing `__metadata__` host-verify note remains the only Safetensors mutation). Vector `safetensors-sidecar-entangle` is recorded and `safetensors-sidecar-host-verify-only` is cleared only when that hook was actually written. Optional SQLite load-time hook (`generateSidecarSqliteLoaderSnippet` / `prependSqliteSidecarLoaderHook` / `entangleSqliteLoaderWithSidecars`) landed 2026-11-21 nightly and is auto-wired into a same-directory Python loader named `loader.py`, `__init__.py`, or `__main__.py` that already mentions the `.sqlite` / `.sqlite3` / `.db` basename (`selectPythonSqliteLoader` / `discoverPythonSqliteLoader` / `isSafePythonSqliteLoader` / `isSqliteSidecarLoaderHookWired`; `protectTarget` + `hardenProject` post-pass). The hook never rewrites user tables, rows, query results, WAL/FK, or `application_id` / `user_version` (`PRAGMA integrity_check` still holds; the existing schema-comment view remains the only SQLite mutation). Vector `sqlite-sidecar-entangle` is recorded and `sqlite-sidecar-host-verify-only` is cleared only when that hook was actually written. Default OFF via existing `sidecarEntangle`. Remaining: DEX load-time hook; browser WASM loader auto-wire; ESM hook that runs before hoisted *user* imports; MCP one-click polish; other artifact-format shields; sidecarEntangle-off defenseScore gaps.
3. **Deception shields → more formats** — WASM export rename + `wasmPreserveExports` landed; DEX/SQLite/model densify and broader numeric template hygiene still open.
4. **Empirical JADX / Android red-team** — real REA mapping+JNI vs BLA-hardened unsigned APK.
5. **ESP flash / esp-image (#8228)** — if REA moved there; UF2 empirical red-team otherwise.
6. **Dependabot majors #29–#35** — still held pending review.
7. ~~**Polish doctor subsystem list (SQLite / models / BEAM / EVM / Android R8) for parity with shields.**~~ — landed: `bla doctor` probes the SQLite runtime, Safetensors/GGUF, BEAM, EVM and Android DEX+R8 engines (plus JVM, PCAP, GPU PTX, Apple plist, .NET, UF2, IL2CPP, packaging-gates lint and the weave verifier).
8. **Lane-independence lint (#40.1)** — `bla lint-lanes` heuristic shipped; optional CI gate / doctor hook TBD.

## Publish checklist (once a GitHub token exists)

Version-agnostic on purpose: the steps below must stay correct for every
release line, so they never name a concrete version. (An earlier revision
pinned v1.4.0 here and would have cut the wrong release.)

1. Write `CHANGELOG.md` and `docs/releases/v<version>.md`, then bump with
   `npm run release:patch` (or `release:minor`): it runs `sync-version.mjs`
   across every version surface (identity, lockfile, READMEs, plugin manifests,
   website, STATE, NIGHTLY, SECURITY, skills) and commits
   `chore(release): bla-agents v<version>`. CrackMe `SEAL.json#blaVersion` stays
   pinned to the engine version that actually built the committed `hardened/`
   bytes (release rebuilds require private release secrets).
2. Final gate matrix on the Node floor (`engines.node`) **and** current LTS
   (+ Wabt for redteam):
   `npm run build && npm test && npm run benchmark && npm run verify:rea && npm run redteam:rea`
3. Push with tags: `git push --follow-tags` (the `package.json`
   `release:*` scripts already do this; the release workflow then packs,
   attests, and publishes `bla-agents` plus the optional `bla-shield` alias when
   provisioned — do not hand-run `npm publish`).
4. GitHub Release from the `CHANGELOG.md` entry for the new version.
5. Smoke: `npx bla-agents@latest setup -y` + `bla harden .` on a fresh machine  

## Honesty red line

BLA is a **defensive** tool for protecting **your own** software. See [DISCLAIMER.md](DISCLAIMER.md). Do not overclaim: separate empirically verified commodity hits from designed-for / unverified native-tool paths and skipped formats.
