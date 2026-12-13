# Static de-blinding signature regression

_Generated 2026-11-30T01:01:15.045Z · exit 0 (PASS)_

Hardens representative samples end-to-end and checks them against every known competitor static de-blinding matcher (LASIK / ReClarity / anti-bla). A matcher that fires means a fixed fingerprint has crept back into BLA output and a stripper could locate that layer. The adversary tools are NOT run here — only their detection rules, transcribed in `scripts/deblind/signatures.mjs`.

- Corpus: **8** hardened artifact sets, **8** files scanned
- Forbidden signatures checked: **5** · invariance pools: **1**
- Dead (no-op) matchers: **0**

## Forbidden signatures (must be absent)

| Signature | Tool | Result |
| --- | --- | --- |
| `string-decrypt-stub-arithmetic` | LASIK (pktq/lasik, structural) | ✅ evaded |
| `decoy-declaration-stems` | LASIK (pktq/lasik) | ✅ evaded |
| `cognitive-armor-digest-constant` | LASIK / anti-bla | ✅ evaded |
| `honey-sourcemap-literals` | LASIK (pktq/lasik) + ReClarity | ✅ evaded |
| `scrambled-comment-fingerprint` | LASIK (pktq/lasik) | ✅ evaded |

## Invariance pools (bait must vary across builds)

| Pool | Tool | Result |
| --- | --- | --- |
| `runtime-decoy-literal-invariance` | LASIK / anti-bla (structural literals) | ✅ varies |

## Retained tripwires (expected present — NOT leaks)

- `cognitive-armor-interlock` — _interlockSafetyCorpus_ / _deriveContainmentCorpusDigest_ (digest entanglement — strip ⇒ broken program) — present in 8 file(s)
- `alignment-canary-guid` — Alignment-canary GUID in the cognitive-armor head (anti-REA; strip ⇒ broken program) — present in 8 file(s)
