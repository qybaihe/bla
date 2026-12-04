# DEX sidecar load-time hook — design & feasibility

**Status: design only. No `dex-sidecar-entangle` vector is recorded and the
`dex-sidecar-host-verify-only` defenseScore gap is NOT cleared by this
document.** This matches `src/engine/protector.ts` ("Do not record
dex-sidecar-entangle until a load-time hook lands") and the gap text in
`src/engine/defense-score-honesty.ts`.

## Goal

Every other sidecar format now has a load-time strip⇒fail hook: JavaScript,
`.pyc`, GGUF, Safetensors, and SQLite each auto-wire a verifier into a
**same-directory host loader** (`loader.py` / `__init__.py` / `__main__.py`, or
a Node CJS/ESM loader) that already references the artifact. DEX is the only
remaining format stuck at **host-verify-only**. This doc establishes whether the
same pattern can close `dex-sidecar-host-verify-only`, and if not, what can.

## Current DEX state (host-verify-only)

`src/shields/runtime/sidecar-entangle.ts` plants a `bla.sidecar.v1` note as an
**unreferenced, sort-last DEX string-pool entry**:

- `generateSidecarDexStringPoolNote` / `bindDexSidecarEntanglement` embed the
  sidecars-mode binding digest (`computeSidecarBindingDigest(..., "sidecars")`)
  as a JSON note in a planted pool string.
- The string is unreferenced, so existing string indices and instruction bytes
  stay unchanged; `file_size`, the SHA-1 signature, and the Adler-32 checksum
  are recomputed so the DEX stays structurally valid.
- `verifyDexSidecarStringPoolNote` lets a **host tool** (outside the running
  app) detect strip/alter and fail closed.

The honest limit, already documented in code: **ART/Dalvik ignore the
unreferenced string**, so stripping the note or deleting a sibling sidecar does
**not** fail the app at process start. There is no runtime strip⇒fail yet.

## Why the other formats' auto-wire pattern does NOT map to DEX

The JS/pyc/GGUF/Safetensors/SQLite hooks all rely on one precondition: a
**loose host script in the shipped layout** that BLA may edit — a `loader.py`
beside the `.gguf`, a `.cjs` beside the `.wasm`. BLA prepends a verifier that
runs in that host's Node/Python process before the artifact is used.

A `.dex` has no such host script in its load path:

1. **The loader is ART/Dalvik, not a script.** A `.dex` is loaded and executed
   by the Android runtime inside the app process. A load-time check has to run
   as **Java/Kotlin bytecode** (a class static initializer, `Application.onCreate`,
   an early `ContentProvider`) or as **native/JNI** code — never as a Node or
   Python preamble BLA can prepend to a sibling file.
2. **Rewriting the DEX to inject that class is the red line.** Adding a verifier
   class and wiring it to run at startup changes the string/type/method pools
   and instruction bytes, and almost always forces an **APK re-sign** — which BLA
   refuses by design for signed APKs (`protectZipOrApkBuffer` / the signed-APK
   refusal). The current string-pool note exists precisely because it avoids all
   of that.
3. **There is no loose file to auto-wire.** The app's own Java/Kotlin source is
   not in the shipped artifact, so there is nothing analogous to `loader.py` for
   BLA to edit at protect time.

**Conclusion: an auto-wired, behavior-preserving DEX load-time hook analogous to
the other formats is not feasible.** Any real runtime check must be wired by the
developer into their own app, or must rewrite+re-sign the APK (out of scope).

## Options considered

| # | Approach | Verdict |
|---|----------|---------|
| 1 | Rewrite the DEX to inject a verifier class + hook app entry | **Rejected** — changes pools/instruction bytes, forces APK re-sign (unsupported by design); breaks the "indices/instructions unchanged" red line. |
| 2 | BLA **emits** a developer-wired Java/Kotlin verifier snippet (static initializer / `Application.onCreate`) | **Recommended** — no artifact rewrite; the developer pastes it into their app's early init. |
| 3 | JNI/native verifier shipped in a decoy `.so` | Possible but heavier; overlaps the existing R8/JNI decoy work (`android-r8.ts`). Still needs a manifest/native-load entry the developer wires. |
| 4 | Manifest `ContentProvider` / `android:name` auto-start hook | Still requires manifest + class changes → rewrite + re-sign. Rejected for the same reason as (1). |

## Recommended design (option 2, host-opt-in)

Mirror how the WASM **browser** hook is shipped (host-opt-in, not auto-wired):

- Add a generator, e.g. `generateDexSidecarVerifierSnippet(options)`, that emits
  a small **Java/Kotlin** class the developer adds to an early-loaded point in
  their app. At runtime it:
  1. reads the planted `bla.sidecar.v1` pool note from its own classes.dex
     (via the packaged `classes.dex` / `DexFile` path the developer passes, not
     by re-parsing a foreign file),
  2. recomputes the **sidecars-mode** digest over the sibling sidecar files
     (`entryPath ␀ Σ(path ␀ bytes ␀) seedTag`, SHA-256 — identical preimage to
     `computeSidecarBindingDigest`),
  3. throws / aborts on mismatch (hard-fail, or soft-fold when `softFold`).
- Ship it as documented, **developer-wired** output. Because BLA cannot confirm
  the snippet was actually wired into the app, the `dex-sidecar-host-verify-only`
  gap **stays** and `dex-sidecar-entangle` is **not** recorded — exactly the
  honesty posture used before the Node WASM hook was auto-wired.

## Why this is design-only here

A Java/Kotlin (or JNI) verifier cannot be built or equivalence-tested in this
repo: there is no Android/JVM toolchain (`javac`/`d8`/`gradle`) or ART runtime
in the build, and the project's test harness executes Node/Python artifacts
only. Shipping an untested verifier would violate the honesty bar and the
CONTRIBUTING rule that every shield carry an executing equivalence test.
Implementation should land in an environment with an Android toolchain, where
the emitted snippet can be compiled, wired into a fixture app, and proven to
(a) keep the app behavior-equivalent and (b) fail closed on strip/sibling
tamper — only then may the vector be recorded and the gap cleared.

## Related

- `src/shields/runtime/sidecar-entangle.ts` — DEX note (`generateSidecarDexStringPoolNote`,
  `bindDexSidecarEntanglement`, `verifyDexSidecarStringPoolNote`), and the
  completed load-time hooks for the other formats to mirror.
- `src/engine/defense-score-honesty.ts` — `dex-sidecar-host-verify-only` gap.
- `src/shields/formats/android-r8.ts` — existing R8/JNI decoy surface (option 3).
- `docs/design/sidecar-entry-entanglement.md` — the sidecar-entanglement design.
