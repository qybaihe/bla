# Apple PropertyList & .NET Managed Assembly Defense

## 1. Apple `.plist` Enclave Entitlement Shield (`src/shields/formats/apple-plist.ts`)

`protectAppleXmlPlist` plants decoy Secure Enclave entitlement keys, canary credentials, transport endpoints, and diagnostic records in the root `<dict>`, and normalizes the `<!DOCTYPE plist ...>` declaration to the standard subset-free Apple plist DOCTYPE so Apple's `plutil` / `PropertyListSerialization` accepts the output (`triggersInternalSubsetBudgetAbort: false`). If an input DOCTYPE carries an internal `[...]` subset, safe internal text entities referenced in element text are expanded under strict count, nesting, and byte caps before normalization; external (`SYSTEM`/`PUBLIC`), parameter, recursive, attribute-injecting, or oversized entity declarations are left byte-exact and reported via `protectionSkipped` instead of being passed through.

Binary plists (`bplist00`/`bplist01`) are never appended to past EOF: their fixed 32-byte trailer must stay the final 32 bytes, and inserting decoys after it makes every parser read the decoy text as the trailer. The shield inserts its decoy records into the root dictionary before rebuilding the offset table and trailer, so the object table, offset table, and trailer remain valid, and measures object-graph nesting depth with an iterative memoized walk for `exceedsBinaryPlistNestingDepth` (against `REA_MAX_BINARY_PLIST_NESTING_DEPTH = 128`). Inputs shorter than 40 bytes (8-byte header + 32-byte trailer) are refused.

## 2. .NET Managed Metadata Representation Amplification (`src/shields/formats/dotnet-managed.ts`)

In `REA/src/dotnet/ManagedDecodeBudget.ts`, every metadata table row reserves `256` bytes and every UTF-8 string reserves `encodedBytes * 6 + 2` bytes against a 64 MiB ceiling, while `managed-pinvoke-import` entries trigger mandatory native ABI reconstruction obligations.

`protectDotnetManagedBuffer` appends its NUL-joined decoy metadata trailer after the PE image. Because an Authenticode digest covers every byte outside the certificate table, an Authenticode-signed managed assembly (`IMAGE_DIRECTORY_ENTRY_SECURITY`) is kept byte-exact instead of appended to, with zero decoy/chaff counts and the reason surfaced via `protectionSkipped` (CLI exit 2, MCP `isError: true`, `defendTarget` `overallSuccess: false`). Strip the signature before hardening, or harden the unsigned assembly first and re-sign the hardened output afterwards. Signed native (non-CLR) PE buffers still throw `UnsupportedDotnetManagedError` at the managed admission gate.
