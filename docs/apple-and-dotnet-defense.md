# Apple PropertyList & .NET Managed Assembly Defense

## 1. Apple `.plist` Internal Subset Budget Trap (`src/shields/formats/apple-plist.ts`)

In `REA/src/artifacts/apple/PropertyListDecodeBudget.ts:80`:
```ts
if (token.doctype) {
  if (token.internalSubset)
    throw fail("expansion", `XML plist internal entity expansion exceeds ${budget}`);
}
```
REA rejects any XML `.plist` whose `<!DOCTYPE plist ...>` tag contains a `[` bracket (`internalSubset = true`), even when the internal subset `[]` is completely empty and defines zero XML entities!

`protectAppleXmlPlist` injects `<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd" []>`, which is 100% valid XML 1.0 for Apple's `PropertyListSerialization` while causing REA's `preflightPropertyListDecode` to immediately abort.

Binary plists (`bplist00`/`bplist01`) are never appended to past EOF: their fixed 32-byte trailer must stay the final 32 bytes, and inserting decoys after it makes every parser read the decoy text as the trailer. The shield inserts its depth guard and canary records immediately before that trailer, so the object table, offset table, and trailer remain valid. Inputs shorter than 40 bytes (8-byte header + 32-byte trailer) are refused.

## 2. .NET Managed Metadata Overlay (`src/shields/formats/dotnet-managed.ts`)

`protectDotnetManagedBuffer` appends a NUL-joined text overlay after the PE image. The overlay sits outside the PE sections and adds no CLR metadata tables, rows, or `#Strings` entries, so it does not charge REA's `ManagedDecodeBudget` (`reserveRow` / `reserveString`). The report keeps the legacy charge fields at zero and reports the measured `appendedMetadataBytes`; the decoy P/Invoke names and canary bait remain as plain text. Because an Authenticode digest covers every byte outside the certificate table, an Authenticode-signed managed assembly (`IMAGE_DIRECTORY_ENTRY_SECURITY`) is kept byte-exact instead of appended to, with zero decoy/chaff counts and the reason surfaced via `protectionSkipped` (CLI exit 2, MCP `isError: true`, `defendTarget` `overallSuccess: false`). Strip the signature before hardening, or harden the unsigned assembly first and re-sign the hardened output afterwards. Signed native (non-CLR) PE buffers still throw `UnsupportedDotnetManagedError` at the managed admission gate.
