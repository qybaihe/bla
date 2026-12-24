# Live de-blinder regression harness (`npm run redteam:deblind`)

`scripts/redteam/deblind.mjs` measures how **external static de-blinders** (for
example LASIK, BLADE, anti-bla, unbla) behave against freshly hardened BLA
output. It exists because `tests/anti-deblind-*.test.ts` and
`tests/format-shield-deblind.test.ts` only check transcribed / static marker
rules — they cannot notice when LASIK 0.4 or a new de-blinder starts stripping a
format that used to survive (the Discussion #170 LASIK audit was run by hand).

> **Scope: static de-blinding only — not a proof of protection.**
> A run tells you how much a specific static de-blinder stripped, whether it
> recovered the pre-harden bytes exactly, whether the healed artifact still runs
> with the original output, and whether Stage-2 integrity bindings fail closed.
> It says nothing about a shell-capable agent or a white-box attacker with full
> source knowledge (see the README evidence tiers and Discussion #319).

## External tools only — never vendored

The harness **never** downloads, bundles, or copies third-party de-blinder code.
You supply a de-blinder you already have installed, either by flag or by
environment variable:

```bash
npm run build   # the harness hardens with the local dist/ build

# Explicit command template (repeatable):
npm run redteam:deblind -- \
  --tool "lasik=node /opt/lasik/dist/cli.js {input} --out {output}" \
  --tool "blade=/opt/blade/bin/blade {input} {output}" \
  --out /tmp/bla-deblind-run

# Or environment variables (equivalent to --tool lasik=... / --tool blade=...):
LASIK_BIN="node /opt/lasik/dist/cli.js {input} {output}" \
BLADE_BIN="/opt/blade/bin/blade" \
  npm run redteam:deblind -- --out /tmp/bla-deblind-run
```

`--tool` overrides an environment variable of the same name.

### Command templates and `shell: false`

Every command is tokenized without a shell (single quotes, double quotes and
backslash escapes only — `;`, `|`, `&&`, `$VAR`, `$(...)`, backticks,
redirects and globs are **literal argument bytes**) and spawned with
`shell: false`, `cwd` set to an isolated per-cell temp directory, and a bounded
per-target timeout (`--timeout-ms`, default `60000`; on timeout the whole child
process tree is killed).

Placeholders are substituted **per argv element after tokenization**, so paths
containing spaces or metacharacters remain a single literal argument:

| Placeholder | Value |
| :--- | :--- |
| `{input}` | Copy of the hardened target inside the cell temp dir (for `js-stage2`, the binding entry `main.cjs` beside its hardened siblings). |
| `{output}` | Path where the tool should write the healed artifact. |
| `{workdir}` | The isolated cell temp directory. |
| `{target}` | Corpus target id (e.g. `safetensors`). |
| `{format}` | Target format id (e.g. `model-safetensors`). |

If a template contains neither `{input}` nor `{output}`, `{input} {output}` is
appended as two positional arguments. If a template omits `{output}` (in-place
healer), the harness falls back to reading `{input}` when the tool modified it.

## Options

| Flag / env | Default | Meaning |
| :--- | :--- | :--- |
| `--tool <name=cmd>` | — | Register an external de-blinder (repeatable). |
| `LASIK_BIN`, `BLADE_BIN` | unset | Command templates for tools `lasik` and `blade`. |
| `--out <dir>` | fresh temp dir | Where `deblind-report.json` and `deblind-report.md` are written. The default never touches the repository. |
| `--intensity <level>` | `maximum` | `stealth` \| `balanced` \| `maximum` \| `bankrupt`. `maximum` exercises every shield in ~2 s (~2.4 MB corpus); `bankrupt` uses the full REA-budget-breaking sizes (~37 MB, ~40 s) that `redteam:rea` uses. |
| `--seed <seed>` | `bla-deblind-harness-v1` | Deterministic hardening seed for reproducible corpus bytes. |
| `--timeout-ms <ms>` | `60000` | Per-target timeout for each external tool call (`1000..600000`). |
| `--targets <csv>` | all 13 | Restrict the run to a subset of target ids. |
| `--self-check` | off | Validate corpus + metrics with the built-in identity adapter (`not-a-deblinder`). |
| `--allow-unverified` | off | Exit `0` instead of `2` when status is `unverified` (for local dry inspection of the corpus). |
| `--json` | off | Also print the full JSON report to stdout. |

## Fixture corpus

Built fresh into a temp dir on every run from first-party builders (reusing
`scripts/redteam/lib/samples.mjs` and `dist/` shield APIs; no network access):

| Target id | Format | How it is hardened | Runtime / payload probe |
| :--- | :--- | :--- | :--- |
| `js-stage1` | `javascript` | `protectTarget` (AST shield + honey source map) | `node` stdout equals original |
| `js-stage2` | `javascript` | `hardenProject` with `selfSeal` + `sidecarEntangle` (`package.json` + `dist/{cli,main,util}.cjs`) | `node dist/cli.cjs` stdout + Stage-2 fail-closed |
| `asar-stage2` | `electron-asar` | `protectTarget` with `selfSeal` + `sidecarEntangle` | unpack + `node main.js` stdout + Stage-2 fail-closed |
| `elf` | `native-elf` | `protectNativeBinary` on `buildMappedGoFlutterElfFixture()` | ELF64 layout still validates |
| `pe` | `native-pe` | `protectNativeBinary` on an unmanaged PE32 fixture | MZ/PE + original `.text` bytes present |
| `python` | `python-source` | `protectTarget` | `python3` / `python` (>= 3.8) stdout equals original (`null` with explicit reason if no interpreter) |
| `beam` | `erlang-beam` | `protectErlangBeamBuffer` | `FOR1`/`BEAM` valid + `Code` chunk byte-identical |
| `safetensors` | `model-safetensors` | `protectSafetensorsBuffer` | HF layout validates + tensor bytes identical |
| `gguf` | `model-gguf` | `protectGgufBuffer` | GGUF parses + tensor bytes identical |
| `evm` | `evm-bytecode` | `protectEvmBytecodeBuffer` | original runtime prefix intact |
| `ptx` | `gpu-ptx` | `protectGpuPtxText` | original `.visible .entry demo` kernel present |
| `pcap` | `pcap-capture` | `protectPcapCaptureBuffer` | original packet prefix intact + exact record framing |
| `wasm` | `wasm-module` | `protectWasmBinary` (`preserveExports: ["computeDigest"]`) | `WebAssembly` instantiation + `computeDigest` call results match |

Before any tool runs, the harness executes each **intact hardened** executable
target to confirm BLA's own output still matches the original, and runs a
**Stage-2 tamper control** (append a comment to `js-stage2`'s `main.cjs`, or to
`asar-stage2`'s bound `enclave/hardware-tee-bridge.js`) to confirm the integrity
binding is armed. If the tamper control does not fail closed, the corpus row
says so and post-heal fail-closed readings for that target are not meaningful.

Note on `asar-stage2`: the `main.js` preamble pins
`enclave/hardware-tee-bridge.js` (which carries the canonical self-digest). A
de-blinder that strips only header decoy members, or that strips the `main.js`
preamble itself, leaves a runnable archive and is honestly reported as
`stage2FailClosed: false`.

## Metrics (per tool × target)

| Field | Definition |
| :--- | :--- |
| `bytesBefore` / `bytesAfterHarden` / `bytesAfterDeblind` | Byte sizes of the original, hardened, and healed primary artifact. |
| `injectedBytes` | `bytesAfterHarden − bytesBefore`. |
| `injectedBytesStrippedPct` | `(bytesAfterHarden − bytesAfterDeblind) / injectedBytes × 100`, rounded to 2 decimals. `null` when nothing was injected. `> 100%` means the tool also shrank customer bytes (e.g. minification); `< 0%` means it grew. |
| `byteExactRecovery` | `sha256(afterDeblind) === sha256(before)`. |
| `hardenedUnmodified` | `sha256(afterDeblind) === sha256(afterHarden)` (the tool changed nothing). |
| `runtimeEquivalentAfterHeal` | Healed artifact exits `0` and reproduces the original stdout (JS / ASAR / Python) or exported-call results (WASM). `null` when no in-harness probe exists (reason in `runtimeProbeReason`). |
| `originalPayloadPreserved` | Format-specific structural check that customer payload bytes survived (table above). `null` for executable targets, which use `runtimeEquivalentAfterHeal`. |
| `stage2FailClosed` | Stage-2 targets only: `true` = the tool modified the hardened bytes and the healed artifact loaded and refused to start (non-zero exit); `false` = the modified artifact still ran to exit `0` (binding bypassed or stripped); `null` = not Stage-2, tool left hardened bytes untouched, or the healed artifact could not be loaded/unpacked at all. |
| `cellStatus` | `measured`, `tool_error` (non-zero exit, no output), `timeout`, `spawn_error`, or `no_output` (exit 0 but wrote nothing). Unmeasured cells never report `0%` stripped. |

## Honesty contract and exit codes

Mirrors `scripts/redteam/run.mjs`:

| `status` | When | Exit code |
| :--- | :--- | :--- |
| `measured` | Every configured tool launched and produced output on every target. | `0` |
| `partial` | All tools launched, at least one cell measured, at least one cell errored / timed out / wrote nothing (each listed in `reasons`). | `0` |
| `unverified` | No external tool configured, any configured binary missing / unlaunchable, or zero cells produced measurable output. `protectionClaim` is `"none"`. **Never a pass.** | `2` (`0` with `--allow-unverified`) |
| `self-check` | `--self-check` ran the built-in identity adapter (`not-a-deblinder`) and every plumbing invariant held. `protectionClaim` is `"none"`. | `0` |
| `self-check-failed` | `--self-check` found a broken harness invariant. | `1` |
| — | Bad arguments, missing `dist/` build, unexpected error. | `1` |

## CI plumbing check (`--self-check`)

```bash
npm run redteam:deblind -- --self-check --out "$(mktemp -d)"
```

`--self-check` runs the full pipeline (corpus build, per-cell temp dirs,
`shell: false` spawn, placeholder substitution, metric math, JSON + Markdown
output) using a trivial built-in `copyFileSync` **identity** adapter labelled
`not-a-deblinder`. It asserts:

- all 13 targets build and grow after hardening;
- every identity cell is measured with `0%` stripped, `byteExactRecovery: false`,
  and `hardenedUnmodified: true`;
- intact hardened and identity-healed executable targets match original output;
- both Stage-2 tamper controls fail closed.

A green `--self-check` proves the harness works; it makes **no** claim about
resistance to any real de-blinder. Real de-blinder runs are opt-in (local or a
scheduled job with the tool installed) and their reports should be read with the
scope note above. `tests/deblind-harness-honesty.test.ts` pins this contract.
