# LYRA v2.4 — macOS arm64 (Nuitka onefile + BLA hardened)

Built with Nuitka 4.4.4 `--onefile` on macOS 11+ (arm64), then hardened with
BLA `defend --intensity bankrupt` (BLA 3.10.21).

| File | Size | SHA-256 |
| --- | --- | --- |
| `LYRA_v2.4_macos_arm64_shielded` | 89,904,238 | `13757263dbe215f66a9b5acba0d6dee1e89c3e627e463d943525d670e1e577c8` |

## How it was made

1. `nuitka --onefile --enable-plugin=tk-inter --include-package=core --include-package=ui ...`
   on `main.py` (settings template scrubbed: no license key, no session id).
2. `codesign --remove-signature` (BLA skips a Mach-O that carries a code
   signature, because its shield is an EOF trailer).
3. `npx bla-agents@3.10.21 defend <binary> --intensity bankrupt`
   → defense score 68/100, all Counter-REA gates passed, container
   `BLA_PROTECTED`, ~1.17 MB shield trailer appended.
4. The trailer was appended to the **signed** binary and re-signed adhoc
   (`codesign --force --sign -`), so the onefile payload stays intact and
   macOS still runs it.

## Verification

- `npx bla-agents@3.10.21 verify <shielded>` → 68/100, ALL COUNTER-REA GATES PASSED.
- Fresh-folder smoke: boots to the sign-in window, creates `lyra_data.db`
  (9,564 stations) and the 33-key scrubbed `settings.json` next to the exe.

## Notes

- Adhoc signed, not notarized: first launch needs right-click → Open, or
  `xattr -d com.apple.quarantine LYRA_v2.4_macos_arm64_shielded`.
- BLA's shield is an unmapped EOF trailer (strippable by truncation); the
  score is capped at 68 for that reason.
