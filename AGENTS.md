# AGENTS.md — Repository Guide for Coding Agents

This repository contains **BLA (`bla-agents` — Blind LLM Agents)**, an open-source adversarial Blue Defense toolkit engineered to protect software artifacts against AI reverse-engineering agents (specifically `morluto/rea`).

## Project Layout

- `src/identity.ts`: Product metadata (`bla-agents`) and exact `REA_INTERNAL_LIMITS` constants.
- `src/core/`:
  - `types.ts`: Domain interfaces (`AuditReport`, `ProtectionResult`, `VerificationReport`, `BenchmarkReport`).
  - `detector.ts`: Magic-byte and file-extension format detection across 26 artifact formats (`ArtifactFormat` in `types.ts`, plus the `directory` and `unknown` sentinels).
  - `sqlite-runtime.ts`: Lazy `node:sqlite` `DatabaseSync` loader validating Node `^22.23.4 || >=24.0.0`.
  - `output-path.ts`: Safe output path admission checks (`assertSafeOutputPath`).
  - `output-registry.ts`: Per-user, content-addressed registry of files BLA wrote (`registerBlaOutput`, `isKnownBlaOutput`, `resolveBlaStateRoot`; `BLA_STATE_DIR` overrides the location) so hardened output is never discovered, linted, or hardened again.
  - `dev-tooling.ts`: Narrow filename / `package.json` heuristics that keep toolchain files (tool configs, tests, build/release scripts) out of discovery, and the declared runtime entries (`main` / `bin` / `exports`) in; also reads the console scripts a Python project declares (`readPythonDeclaredEntryModules`).
  - `release-exposure.ts`: Bounded read-only source-map & symbol exposure scanner (`inspectReleaseExposure`).
  - `config.ts`, `exclude.ts`, `walk.ts`, `sibling-globs.ts`: project config admission, exclusion globs, bounded directory walking, and sibling-glob compilation.
  - `manifest-signing.ts`, `manifest-signature-verification.ts`, `manifest-verify.ts`: Ed25519 attestation signing, pinned-key verification, and manifest/artifact streaming checks.
  - `coverage-contract.ts`, `debug-posture.ts`, `identifiers.ts`, `llm-directives.ts`, `sarif.ts`, `terminal-text.ts`, `release-plan.ts`: coverage contract, debug-posture classification, identifier rules, opt-in LLM directives, SARIF export, terminal sanitization, and dual-tarball release planning.
  - `prng.ts`: Deterministic xorshift/mulberry32 PRNG (`SeededPrng`).
  - `token-estimator.ts`: Models REA MCP tool turns and token cost across Claude Opus 4, Sonnet 4, and o3.
- `src/shields/`:
  - `exhaustion/`: Surgical Resource-Exhaustion Engine (`rea-budget-matrix.ts`, `obligation-flooder.ts`, `callgraph-labyrinth.ts`, `bpe-token-amplifier.ts`, `wasm-interface-exhaustion.ts`, `cdp-shape-budget-breaker.ts`, `frida-capture-saturation.ts`, `regex-worker-tarpit.ts`, `asar-header-amplifier.ts`).
  - `deception/`: Surgical Model-Misjudgment Induction & Cognitive-Armor Engine (`shadow-business-logic.ts`, `evidence-contract-poison.ts`, `architecture-mirage.ts`, `semantic-honeypot.ts`, `decompiler-illusion.ts`, `prompt-completion-poison.ts`, `diff-noise-injector.ts`, `crash-trace-decoy.ts`, `canary-honeypot.ts`, `system-diagnostic-decoy.ts`, `cognitive-armor-trigger.ts`, `hypothesis-revision-decoy.ts`, `comment-scramble.ts`, `format-payloads.ts`).
  - `chaff/chaff-generator.ts`: Generates benign hardware-enclave delegation manifests and decoy offset contracts.
  - `tarpit/opaque-predicates.ts` & `tarpit-generator.ts`: Number-theoretic opaque predicates ($O(1)$ runtime invariants) and REA Semantic Budget Breakers.
  - `runtime/runtime-shield.ts` & `runtime/memory-diff-shield.ts`: "Truman Show" Anti-CDP / Anti-Inspector / Anti-Frida dynamic runtime deception shield, plus Synchronized Shadow Heap Churn and Split-Share Rolling XOR memory masking against $M_0 \to M_1$ runtime memory diffing. Also `runtime/self-seal.ts` (opt-in self-integrity preamble), `runtime/browser-self-seal.ts` (opt-in browser-safe self-seal folded into the opaque seed; `sync-tostring` / `async-module`, no Node built-ins), `runtime/sidecar-entangle.ts` (interleaved strip⇒fail sibling binding), `runtime/sidecar-loaders/asar.ts` (extracted Electron ASAR archive-note & main-JS preamble cluster), and `runtime/wasm-browser-sidecar-loader.ts` (host-opt-in WebCrypto + fetch browser WASM loader hook).
  - `javascript/ast-shield.ts` & `javascript/node-runtime-carrier.ts`: Babel AST shield combining opaque ternaries, Electron IPC de-literalization, exhaustion suite, and deception suite; the runtime carrier binds the shield into the emitted entry.
  - `weave/weave-decoy.ts`: AST-level surgical weave workorder + structural weave verifier (`bla-weave-plan/v1`, `bla-weave-verify/v1`).
  - `formats/`: Format-specific shields — `sourcemap.ts`, `honey-sourcemap-shape.ts`, `asar.ts`, `electron-fuses.ts`, `electron-asar-integrity.ts`, `wasm.ts`, `python.ts`, `python-ast-weave.ts`, `python-pyc-weave.ts`, `native.ts`, `sqlite.ts`, `model.ts`, `gguf-layout.ts`, `mobile-game.ts`, `apple-plist.ts`, `dotnet-managed.ts`, `headers.ts`, `archive.ts`, `android-dex-xref.ts`, `dex-layout.ts`, `android-manifest.ts`, `android-r8.ts`, `bun-standalone.ts`, `erlang-beam.ts`, `evm-bytecode.ts`, `firmware-uf2.ts`, `go-flutter-exhaustion.ts`, `gpu-ptx.ts`, `jvm-bytecode.ts`, and `pcap-capture.ts`.
- `src/bundler/index.ts`: Vite, Rollup, Webpack, and esbuild bundler plugins (`bla-agents/bundler`).
- `src/engine/`: `defender.ts` (One-Click 5-Stage `defendTarget`), `auditor.ts`, `protector.ts`, `verifier.ts`, `verify-sidecar.ts` (offline strip⇒fail host checks), and `benchmark.ts` (16-target showcase benchmark); plus `harden.ts` (discovery, `hardenProject`, the report's `nextSteps`), `harden-apply.ts` (`apply` / `restore`: promote hardened files over build output with out-of-project backups, plus the opt-in post-apply `--smoke-cmd` / `--smoke-timeout` gate with automatic rollback), `browser-bundle.ts` (which JS artifacts run in a browser and therefore cannot host the Node integrity bindings), `bind-scope.ts`, `encrypt-strings.ts`, `string-decoder-stub.ts`, `packaging-gates.ts`, `integrity-coverage.ts`, `run-evidence.ts`, `polymorph-report.ts`, `rea-observability.ts`, `defense-score-honesty.ts`, and the `*-lint.ts` packaging / red-blue gates (`js-aes-unwrap`, `js-wasm-hydrate-dump`, `lane-independence`, `panel-derive-abi`, `plaintext-secret`, `release-hygiene`, `seal-commitment`, `wasm-param-carrier`, `wasm-seal-xor-known-plaintext`, `wasm-xor-mask-sidecar`).
- `src/mcp/server.ts`: JSON-RPC 2.0 MCP stdio server exposing 31 tools (full catalogue in `docs/cli-and-mcp.md`), including `bla_harden`, `bla_defend`, `bla_audit`, `bla_protect`, `bla_verify`, `bla_benchmark`, `bla_lint`, `bla_weave_plan`, `bla_verify_weave`, `bla_emit_headers`, and `bla_doctor`. It also owns the agent contract: protocol-revision negotiation, the `initialize` `instructions` playbook (`BLA_MCP_INSTRUCTIONS`), `isError` semantics, and compaction of large reports.
- `src/setup/`: Auto-registration for all 10 supported coding agents (Claude Code, Claude Desktop, Cursor, Codex CLI, Gemini CLI, Google Antigravity, Windsurf, VS Code, OpenCode, GitHub Copilot CLI).

## Build & Test Commands

```bash
npm run build
npm test
node dist/cli.js benchmark
node dist/cli.js defend ./dist --manifest
```

`npm run build` ends with `scripts/link-self-bin.mjs`, which links this package's own bins into `node_modules/.bin`. Inside the repo, `npx bla-agents@<version> mcp` (the checked-in `.mcp.json`) resolves to the local package, and without those links it fails with `bla: command not found`.

Tests run with `BLA_STATE_DIR` pointed at a throwaway per-worker directory (`vitest.config.ts`, `tests/setup-state-dir.ts`), so they never read or write the developer's real BLA state or collide with concurrently running suites in the content-addressed output registry. Set it yourself when running `dist/cli.js` by hand against scratch projects.

## Contracts worth keeping

- **A hardened program must still run.** Changes to a shield need an equivalence test that executes the hardened output (`tests/js-shield-consumer-contract.test.ts`, `tests/js-shield-cjs-named-exports.test.ts`, `tests/harden-integrity-honesty.test.ts`, the `fuzz-regression-*` suites), not only a structural assertion.
- **Reports say what was not done.** When a binding, rename, or encoding cannot reach something, the harden report names it (`integrityBindingSkipped`, `integrityBindingUncoveredEntries`, `plaintextSurvivors`, `skippedDevTooling`, …) and `nextSteps` tells the caller what to do about it.
- **Lints that refuse must be precise.** A gate that blocks `bla_harden` is measured against ordinary code first (`tests/lane-independence-precision.test.ts`).
- **A skipped or truncated scan must stay visible.** When a lint stops at its scan window, or a walk cannot read a file, the report names it (`truncated`, `unreadableFiles`, `walkSkipped`, ...). An empty finding list must never stand in for a scan that did not finish (`tests/lint-scan-window-honesty.test.ts`, `tests/audit-unreadable-nested.test.ts`).
