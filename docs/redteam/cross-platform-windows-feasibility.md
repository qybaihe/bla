# Cross-platform empirical REA validation — Windows feasibility report

**Status: not measured on this platform (honest-negative).** No numbers were
produced here, and nothing in this file is a red-team pass. The existing
`empirical-rea-validation.{md,json}` evidence is **macOS arm64 only**; this
report records what it takes to reproduce the `npm run redteam:rea` harness on
Windows, and the concrete blockers hit on one Windows 11 box, so the gap can be
closed on a supported machine.

## Goal

Run the authoritative empirical harness (`npm run redteam:rea`,
`scripts/redteam/run.mjs`) on a non-macOS platform and record genuine
before/after + REA budget/error outcomes, so the committed evidence is not
single-platform. Per the project honesty bar, a format is "verified" only when
it tripped a real REA resource limit **on the platform tested** — so results
must come from an actual run, never a model or a port of the macOS numbers.

## Environment tested

| Item | Value |
|------|-------|
| OS | Windows 11 Pro (10.0.26300) |
| Node.js | v24.16.0 (single install; no `nvm` / `fnm` / `volta`) |
| Adversary repo | `morluto/rea`, public, HEAD `776ddcaf` (2026-12-04) |
| `wabt` (wasm-validate / wasm-objdump / wasm2wat) | **absent** |
| `tshark` | **absent** |

## What is reproducible

- **`morluto/rea` is public and clones cleanly** (`git ls-remote` + a
  `--depth 1 --no-recurse-submodules` clone succeeded; ~185 MB working tree,
  10,180 files). So the adversary side is obtainable without special access.
- The harness resolves the REA checkout from `../rea` (sibling of this repo) or
  `$REA_ROOT`, and considers REA "ready" when `../rea/dist/go/GoBinaryImage.js`
  exists (`scripts/redteam/lib/paths.mjs` → `reaDistReady()`). REA's source
  (`src/go/GoBinaryImage.ts`) is present; it must be **built** to `dist/`.

## Blockers on this box

1. **Node engine gate (hard stop).** `morluto/rea` declares
   `engines.node = "^22.23.4 || ^24.22.1 || >=26.12.1"` **and** ships
   `.npmrc` with `engine-strict=true`. Node **v24.16.0** satisfies none of
   those ranges (it is below `24.22.1`), so `npm install` in the REA checkout
   fails outright with `EBADENGINE` before any build can start. No Node version
   manager is installed, so there is no satisfying runtime already on the box.
2. **Heavy monorepo build.** Even past the engine gate, REA builds via Turbo
   (`build` → `turbo run artifacts:skills --force`), runs a `prepare` script on
   install, and references a prebuilt native addon
   (`native/windows/build/rea-windows-x64.node`). Producing `dist/` is a
   non-trivial, multi-step build, not a single `tsc` pass.
3. **Missing native tools for two formats.** `resolveWabtEnv()` /
   `resolveTsharkEnv()` (in `paths.mjs`) find neither WABT 1.0.42 nor `tshark`.
   The **WASM** and **PCAP** probes depend on these, so those two formats
   soft-skip on this box regardless of whether REA builds.

Because of blocker (1), `npm run redteam:rea` here takes the harness's own
"REA not ready" branch and prints `status: "unverified"` (exit 0) — explicitly
**not** a pass.

## What would run once REA builds

The remaining ~12 formats are pure-JS REA parsers that need no native tooling
and should measure on Windows: `go_buildinfo`, `flutter_pool`, `erlang_beam`,
`evm_bytecode`, `safetensors`, `gguf`, `gpu_ptx`, `electron_asar`, `sqlite_db`,
`electron_fuses`, `javascript`, `javascript_strings`. (`wasm_module` needs
WABT; `pcap_capture` needs `tshark`.)

## Reproduction steps on a supported machine

1. Install a Node that satisfies REA's engines: **≥24.22.1** (or `^22.23.4`,
   or **≥26.12.1**). Use the same Node for both repos.
2. Clone the adversary repo as a sibling of this one:
   `git clone https://github.com/morluto/rea ../rea` (or set `$REA_ROOT`).
3. In `../rea`: `npm ci` then build to `dist/` (e.g. `npm run build`) until
   `../rea/dist/go/GoBinaryImage.js` exists.
4. Optional, to also cover WASM + PCAP: install **WABT 1.0.42** and point
   `REA_WABT_BIN_DIRECTORY` at its `bin/`; install **tshark** (on `PATH`, or
   set `REA_TSHARK_COMMAND` to its absolute path).
5. From this repo: `npm run redteam:rea`.

## Note on report output (avoid clobbering macOS evidence)

`scripts/redteam/run.mjs` writes `docs/redteam/empirical-rea-validation.{md,json}`
unconditionally, so running it on another platform **overwrites** the canonical
macOS report. Before committing cross-platform numbers, the harness should
write to a platform-tagged path (e.g. an opt-in `REA_REPORT_SUFFIX`, giving
`empirical-rea-validation.windows.{md,json}`) so per-platform evidence
accumulates instead of replacing the macOS run. That change is left unimplemented
here deliberately: it should be written and tested on a machine that can
actually run the harness, so the suffixed output can be verified end to end.
