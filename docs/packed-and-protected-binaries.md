# Packed, Protected, and Signed Native Binaries

BLA hardens native binaries (ELF, PE, Mach-O) **before** you pack or sign them. Once a
binary carries a commercial protector, a packer, a code signature, or an EOF-relative
archive, BLA leaves it **byte-exact** and says so in `protectionSkipped`.

## Recommended release order

```text
1. bla emit-headers        compile-time decoy header (C/C++, Rust, Go)
2. Compile & link          GCC / Clang / MSVC / rustc / go build
3. bla harden | defend     optional post-link mapped decoy section + metadata (unpacked, unsigned)
4. Protector / packer      VMProtect, Themida/WinLicense, Enigma, MPRESS, UPX
5. Code signing            Authenticode (signtool / osslsigncode), Apple codesign + notarization
```

Why this order matters:

1. **`bla emit-headers` runs first.** Compile-time headers put decoy functions, read-only
   chaff strings, and `>64` `/rustc/<40-hex>/` anchors *inside* your real `.text` and
   `.rodata`, with real cross-references. Every internal identifier (include guard,
   attribute macros, decoy function/table names) is derived from `--seed`, so same-seed
   builds reproduce byte-for-byte and different seeds diverge; C/C++ callers invoke the
   stable public macro `BLA_SHIELD_ANCHOR(seed)`.

   ```bash
   bla emit-headers --lang c    --seed "$RELEASE_SEED" -o src/bla_shield.h
   bla emit-headers --lang rust --seed "$RELEASE_SEED" -o src/bla_shield.rs
   bla emit-headers --lang go   --seed "$RELEASE_SEED" -o bla_shield.go
   ```

   MCP equivalent: `bla_emit_headers` with `{ "language": "c" | "rust" | "go" }`.
2. **Post-link `bla harden` / `bla defend` runs on the unpacked, unsigned output.** It
   injects a mapped `R-X` decoy section and Counter-REA metadata (rustc commit hashes,
   Electron fuse sentinels, Go/Dart build-info) while the binary layout is still yours
   to change.
3. **Your protector or packer runs after BLA.** VMProtect, Themida/WinLicense, Enigma,
   MPRESS, and UPX checksum or re-layout the image they are given. Running BLA *after*
   packing would append a section outside the protected region and can trip the
   protector's own self-integrity or watermark check (issue #169).
4. **Code signing runs last.** Authenticode (PE certificate table, `DataDirectory[4]`)
   and Mach-O `LC_CODE_SIGNATURE` hash the final image; any byte change afterwards
   invalidates the signature.

## Why signed and pre-packed inputs are left byte-exact

Since **v3.11.0** (PR #846), BLA detects these carriers from public PE/ELF/Mach-O format
structures and preserves them byte-for-byte instead of silently corrupting them or
reporting a passthrough as protected:

| Input | Detection | Result |
| :--- | :--- | :--- |
| Pre-packed PE / ELF / Mach-O | Section or segment names for **UPX**, **VMProtect** (`.vmp0`/`.vmp1`/`.vmp2`), **Themida/WinLicense** (`.themida`/`.winlice`), **Enigma**, **MPRESS**, plus **Nuitka onefile** trailers | Byte-exact; `protectionSkipped: "input appears pre-packed with <label>; left byte-exact (decoy sidecar only) — harden the unpacked build output before packing"` |
| Code-signed Mach-O | `LC_CODE_SIGNATURE` (thin and fat) | Byte-exact; `protectionSkipped` tells you to harden before `codesign` |
| Authenticode PE | Non-empty certificate table (`DataDirectory[4]`) | Byte-exact; `protectionSkipped` tells you to harden before signing |
| EOF-relative archives | PyInstaller (`MEI` cookie), `deno compile` (`d3n0l4nd`), ZIP-SFX (EOCD at EOF) | Byte-exact; `protectionSkipped` tells you to harden the sources/payload before bundling |
| Bun standalone executable | Appended Bun module graph | Byte-exact executable + `.bunfs-snapshot` decoy sidecar (the one carrier where that sidecar is the intended vector) |

Reporting rules that go with this:

- A byte-exact binary is **never** reported `BLA_PROTECTED`. A sibling `.bunfs-snapshot`
  decoy written next to a non-Bun binary does not flip the audit verdict.
- `bla harden` names skipped artifacts in `artifacts[].protectionSkipped` and summarizes
  them in `nextSteps`.
- Repacking an `.asar` inside a macOS `.app` whose `Info.plist` pins
  `ElectronAsarIntegrity` emits a `protectionWarnings` entry naming the stale header
  hash and the required `codesign` re-sign step, and leaves that `Info.plist` byte-exact.

After packing and signing, verify the signature on the final artifact:

```bash
# Windows (Authenticode)
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /a dist/app.exe
signtool verify /pa /v dist/app.exe

# macOS (Developer ID + hardened runtime)
codesign --force --options runtime --timestamp \
  --sign "Developer ID Application: Your Org (TEAMID)" dist/YourApp.app
codesign --verify --strict --verbose=2 dist/YourApp.app
```

## The `native-postlink-cfg-untouched` honesty cap (78)

Post-link native shielding plants mapped sections and metadata; it does **not** rewrite
compiled `.text` control flow, `.dynsym` exports, or `.init_array`. BLA reflects that
limit in `defenseScore` instead of hiding it:

- `native-postlink-cfg-untouched` — caps `defenseScore` at **78** for native binaries.
- `native-trailer-unmapped` — caps `defenseScore` at **68** when no mapped section could
  be injected and decoys live only in an unmapped EOF trailer.

To put decoys inside real `.text` control flow with genuine cross-references, include
`bla emit-headers` output in your build (step 1). Renaming or adding a post-link section
does not rewrite existing code, and BLA does not claim otherwise.

## Scope and licensing

BLA recognizes VMProtect, Themida/WinLicense, Enigma, MPRESS, and UPX purely by parsing
public PE/ELF/Mach-O headers. It never bundles, links, emulates, or unpacks third-party
protector or packer code (UPX is GPL-2.0+; VMProtect and Themida are commercial).

## Related

- [One-click agent defense](./one-click-agent-defense.md)
- [CLI and MCP](./cli-and-mcp.md)
