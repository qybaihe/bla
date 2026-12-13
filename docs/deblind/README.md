# Periodic static de-blinding bypass check

A regression that confirms BLA-hardened output no longer carries any of the
fixed signatures that known competitor **static de-blinding** tools — LASIK
(`pktq/lasik`), ReClarity, and anti-bla-class strippers — use to locate and
excise BLA's protection layers.

## Why this exists

BLA v3.7.0 (upstream `#326`) seed-derived or polymorphized every fixed
fingerprint those strippers keyed on. This check is the standing guard that the
fingerprints stay gone: a regression in any shield that re-introduces a
build-invariant tell would let a stripper find and remove that layer again.

It evaluates the adversary's **detection rules**, transcribed from their
published matcher logic — it never downloads, installs, or runs the adversary
tools. (A fully-automated "fetch + run the competitor tools" setup is blocked by
environment security policy; this statically-checkable regression is the
approved alternative.) Authoritative empirical evidence against the live REA
agent remains `npm run redteam:rea`; this harness guards the de-blinding
fingerprint surface specifically.

## How it works

1. `scripts/deblind/harness.mjs` hardens representative samples end-to-end
   (`protectTarget`, bankrupt intensity, honey source maps + runtime deception)
   across several seeds.
2. `scripts/deblind/signatures.mjs` — the single source of truth — holds every
   known competitor matcher in two forms:
   - **Forbidden signatures** that must be ABSENT from any single artifact
     (greppable decoy stems, the legacy `0x26b5c67b` digest constant, the old
     string-decrypt decode-loop body, enclave/TEE literals inside the honey
     source map, LASIK's scrambled-comment set).
   - **Invariance pools** — bait drawn from a seed-derived pool, where any one
     value may appear per build but the stripper's real signature was that the
     SAME value appeared in EVERY build. These fail only if a value is
     build-invariant across the whole multi-seed corpus.
3. Each matcher ships a `fixture` (a pre-v3.7.0 / adversary-shaped sample it must
   still catch). `deadMatchers()` fails the run if any matcher has rotted into a
   no-op, so the gate can never pass vacuously.

Layers that stay recognizable **on purpose** (the alignment-canary GUID and the
`_interlockSafetyCorpus_` / `_deriveContainmentCorpusDigest_` interlock — anti-
strip tripwires whose removal breaks the program, and the GUID's anti-REA head)
are reported as retained tripwires, never as leaks.

## Running it

```bash
npm run verify:deblind        # standalone periodic report; exit 1 on regression
```

Writes `static-signature-regression.{md,json}` in this directory. The same
catalogue is gated automatically on every CI run through
`tests/anti-deblind-signature-regression.test.ts` (`npm test`) and a dedicated
CI step (`.github/workflows/ci.yml`).

## When a new competitor signature appears

Add it once to `scripts/deblind/signatures.mjs` — a `FORBIDDEN_SIGNATURES` entry
(with a `fixture`) for a fixed literal/shape, or an `INVARIANCE_POOLS` entry for
seed-derived bait — and both the periodic report and the CI gate pick it up.
