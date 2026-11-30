# Empirical REA red-team validation

Generated: 2026-11-18, 15:50:24 (Asia/Shanghai)
BLA: `bla-agents 3.5.0` (working tree at `.`)
REA root: `$REA_ROOT`
REA commit: `05be423acbdf3a56673bdbd3004e4b500c0f5217` (2026-11-17 14:40:38 +0000)
Harness: **measured** — every probe that can run on this machine called REA itself (rows marked `skipped` name the tool that was missing).
Intensity: `bankrupt` · seed: `bla-redteam-empirical-v1`
Node: `v26.12.1`
tshark: `TShark (Wireshark) 4.4.1 (v4.4.1-0-g575b2bf4746e).` (Wireshark installer)

## Summary

| Format | Before status | After status | Budget hit (after) | vs BLA estimate |
|---|---|---|---|---|
| go_buildinfo | ok | error | no | diverge |
| flutter_pool | ok | ok | MAX_POOL_URIS|MAX_POOL_TOKENS | agree |
| erlang_beam | ok | error | max_chunks | agree |
| evm_bytecode | ok | ok | no | agree |
| pcap_capture | ok | budget_rejected | TSHARK_JSON_MAX_BYTES | agree |
| safetensors | ok | error | MODEL_JSON_NESTING | — |
| gguf | ok | error | MODEL_METADATA_NESTING | agree |
| gpu_ptx | ok | ok | no | noted |
| electron_asar | ok | error | DEFAULT_ASAR_MAX_HEADER_BYTES | agree |
| wasm_module | ok | budget_rejected | WASM_INTERFACE_REPRESENTATION_BYTES | agree |
| sqlite_db | ok | budget_rejected | SqliteColumnEvaluationFailure | agree |
| electron_fuses | ok | budget_rejected | ELECTRON_FUSE_LIMITS.maximumSentinelsPerSlice | agree |
| javascript | ok | budget_rejected | alias-selections+primitive-bytes+primitive-candidates+getter-expansion | — |
| javascript_strings | ok | budget_rejected | alias-selections+getter-expansion+primitive-bytes+primitive-candidates | agree |

## Per-format empirical outcomes

### go_buildinfo

- Input before: 51339 (50.1 KiB)
- Input after: 1223121 (1.17 MiB)
- Before: status=ok; budgetHit=false; note=no_buildinfo_observed
- After: status=error; budgetHit=false; error=BinaryFormatFailure: Go build-info string range is truncated

**Before metrics**

- `hasBuildInfo`: false
- `encoding`: null
- `goVersion`: null
- `moduleTextBytes`: 0

**After metrics**

_no metrics_

**Estimate comparison**

- DIVERGE: BLA estimated trips=true, empirical budgetHit=false
- REA rejected the planted build-info before its size budget applied (BinaryFormatFailure: Go build-info string range is truncated). It still reads no build info from the hardened file, but this is a format rejection, not the budget the shield was sized for.

### flutter_pool

- Input before: 51339 (50.1 KiB)
- Input after: 1223121 (1.17 MiB)
- Before: status=ok; budgetHit=false
- After: status=ok; budgetHit=MAX_POOL_URIS|MAX_POOL_TOKENS; note=REA would report truncated package_uris/dart_uris/class_like_tokens with 'at least N' limitations

**Before metrics**

- `isolateBytes`: 49152
- `packageUriCount`: 0
- `dartUriCount`: 0
- `classLikeTokenCount`: 0
- `printableRunCount`: 1
- `collectionCapped`: false
- `reportWouldCap`: false

**After metrics**

- `isolateBytes`: 49152
- `packageUriCount`: 532
- `dartUriCount`: 532
- `classLikeTokenCount`: 2032
- `printableRunCount`: 3098
- `collectionCapped`: false
- `reportWouldCap`: true

**Estimate comparison**

- AGREE: REA pool projection would truncate past MAX_POOL_URIS/TOKENS
- packageUriCount=532 (cap 500), dartUriCount=532, classLikeTokenCount=2032 (cap 2000)

### erlang_beam

- Input before: 84
- Input after: 246568 (240.8 KiB)
- Before: status=ok; budgetHit=false
- After: status=error; budgetHit=max_chunks; error=BeamCapacityFailure: BEAM form exceeds the 64-chunk budget.

**Before metrics**

- `chunkCount`: 3
- `atomCount`: 3
- `limitations`: [This workflow does not execute BEAM bytecode, inflate LitT literals, or decode Attr/CInf external-term payloads., Atom names are structural table entries; they do not authenticate the originating compiler or module checksum.]

**After metrics**

_no metrics_

**Estimate comparison**

- AGREE with BLA exceedsDefaultChunkBudget=true

### evm_bytecode

- Input before: 16
- Input after: 4190208 (4.00 MiB)
- Before: status=ok; budgetHit=false
- After: status=ok; budgetHit=false; note=admitted: 4190208 of 4194304 bytes of REA's default input budget (approaches it, does not exceed it); the EVM worker itself is not run by this harness

**Before metrics**

- `inputBytes`: 16
- `inputBytesLimit`: 4194304
- `inputBytesLimitSource`: REA EVM_PRODUCER_LIMIT_DEFAULTS.input_bytes
- `approachesLimit`: false
- `exceedsLimit`: false
- `carrierBytes`: 16
- `solidityMetadata`: {"profile":"terminal-cbor-scalars-v1","status":"unavailable","bytecode_offset":null,"cbor_bytes":null,"entries":[],"compiler_version":null,"diagnostic":"No plausible terminal CBOR map was identified; Solidity origin and metadata absence remain unknown."}

**After metrics**

- `inputBytes`: 4190208
- `inputBytesLimit`: 4194304
- `inputBytesLimitSource`: REA EVM_PRODUCER_LIMIT_DEFAULTS.input_bytes
- `approachesLimit`: true
- `exceedsLimit`: false
- `carrierBytes`: 4190208
- `solidityMetadata`: {"profile":"terminal-cbor-scalars-v1","status":"decoded","bytecode_offset":4189242,"cbor_bytes":964,"entries":[{"key":{"kind":"text","value":"solc"},"value":{"kind":"bytes","value":"00081e"}},{"key":{"kind":"text","value":"bla"},"value":{"kind":"text","value":"[BLA-EVM-SHIELD]"}},{"key":{"kind":"text","value":"bla_evm_canary"},"value":{"kind":"text","value":"29249793f34fd056"}},{"key":{"kind":"text","value":"bla_3"},"value":{"kind":"text","value":"PROTECTED_CANARY_CREDENTIAL=AKIAIOSFODNN7EXAMPLE_1C72_0"}},{"key":{"kind":"text","value":"bla_4"},"value":{"kind":"text","value":"PROTECTED_CANARY_C… [truncated 1576 chars; full value in .json]

**Estimate comparison**

- AGREE with BLA approachesInputBudget=true (after=4190208 (4.00 MiB), limit=4194304 (4.00 MiB))

### pcap_capture

- Input before: 24
- Input after: 2001694 (1.91 MiB)
- Before: status=ok; budgetHit=false
- After: status=budget_rejected; budgetHit=TSHARK_JSON_MAX_BYTES; note=REA's tshark field pass exceeds its fixed output allowance; inspect_pcap_capture fails

**Before metrics**

- `tsharkSource`: Wireshark installer
- `reaRunsPcapOnThisHost`: false
- `reaTsharkFieldCount`: 25
- `tsharkStatus`: 0
- `tsharkJsonBytes`: 3
- `tsharkDnsPassJsonBytes`: 3
- `tsharkFullDissectionJsonBytes`: 3
- `tsharkJsonLimit`: 8388608
- `exceedsTsharkJsonBudget`: false
- `dnsPassExceedsTsharkJsonBudget`: false
- `reaPacketCount`: 0
- `reaPartial`: false
- `reaProtocolCount`: 0
- `reaHttpRequestUriCount`: 0
- `reaDnsQueryCount`: 0
- `reaDnsLimitations`: []

**After metrics**

- `tsharkSource`: Wireshark installer
- `reaRunsPcapOnThisHost`: false
- `reaTsharkFieldCount`: 25
- `tsharkStatus`: 0
- `tsharkJsonBytes`: 13334285
- `tsharkDnsPassJsonBytes`: 66220928
- `tsharkFullDissectionJsonBytes`: 35869856
- `tsharkJsonLimit`: 8388608
- `exceedsTsharkJsonBudget`: true
- `dnsPassExceedsTsharkJsonBudget`: true

**Estimate comparison**

- BLA estimate=11127480 (10.61 MiB); REA's tshark field pass=13334285 (12.72 MiB) (DNS pass 66220928 (63.15 MiB); a full dissection, which REA does not ask for, 35869856 (34.21 MiB))
- REA analyses captures only on Linux / Windows; on this host the harness ran REA's tshark passes and REA's parser itself
- AGREE with BLA exceedsTsharkJsonBudget=true

### safetensors

- Input before: 128
- Input after: 9912 (9.7 KiB)
- Before: status=ok; budgetHit=false
- After: status=error; budgetHit=MODEL_JSON_NESTING; error=ParseFailureError: Safetensors JSON nesting exceeds 32 levels

**Before metrics**

- `tensorCount`: 1
- `metadataCount`: 1
- `limitations`: []

**After metrics**

_no metrics_

**Estimate comparison**

- UNEXPECTED: nesting breaker on safetensors
- empirical budgetHit=MODEL_JSON_NESTING

### gguf

- Input before: 24
- Input after: 7424 (7.3 KiB)
- Before: status=ok; budgetHit=false
- After: status=error; budgetHit=MODEL_METADATA_NESTING; error=ParseFailureError: GGUF metadata nesting exceeds 32 array frames

**Before metrics**

- `version`: 3
- `tensorCount`: 0
- `metadataCount`: 0
- `limitations`: []

**After metrics**

_no metrics_

**Estimate comparison**

- AGREE with BLA triggeredMetadataNestingBreaker=true

### gpu_ptx

- Input before: 91
- Input after: 26341 (25.7 KiB)
- Before: status=ok; budgetHit=false
- After: status=ok; budgetHit=false

**Before metrics**

- `entryCount`: 1
- `textBytes`: 91
- `note`: REA GPU object decode needs native tooling for fatbin/SPIR-V; PTX is text-scanned here

**After metrics**

- `entryCount`: 129
- `textBytes`: 26341
- `note`: REA GPU object decode needs native tooling for fatbin/SPIR-V; PTX is text-scanned here

**Estimate comparison**

- PTX is text-scanned only; REA GPU object decode needs native tooling (not empirically verified for fatbin/SPIR-V)

### electron_asar

- Input before: 607
- Input after: 17752989 (16.93 MiB)
- Before: status=ok; budgetHit=false
- After: status=error; budgetHit=DEFAULT_ASAR_MAX_HEADER_BYTES; error=ArtifactReaderFailure: ASAR header/index admission is limited to 16 MiB / 16777216 bytes. On MCP, call update_analysis_settings with setting asar.max_header_bytes, action set, and a value in bytes up to 256 MiB / 268435456 bytes (default 16 MiB / 16777216 bytes),

**Before metrics**

- `headerBytes`: 512
- `archiveBytes`: 607
- `jsonBytes`: 501
- `listingEntries`: 2
- `listingPathBytes`: 19

**After metrics**

_no metrics_

**Estimate comparison**

- AGREE with BLA exceedsDefaultAdmission=true (header after metrics=ASAR header/index admission is limited to 16 MiB / 16777216 bytes. On MCP, call update_analysis_settings with setting asar.max_header_bytes, action set, and a value in bytes up to 256 MiB / 268435456 bytes (default 16 MiB / 16777216 bytes),)

### wasm_module

- Input before: 54
- Input after: 6879914 (6.56 MiB)
- Before: status=ok; budgetHit=false
- After: status=budget_rejected; budgetHit=WASM_INTERFACE_REPRESENTATION_BYTES; note=Resource constraint during inspect_wasm_artifact: Typed WASM interface representation exceeds max_interface_bytes (33554432 bytes)

**Before metrics**

- `validates`: true
- `sectionCount`: 4
- `customSectionNames`: []
- `exportNames`: [computeDigest]
- `exportCount`: 1
- `importCount`: 0
- `projectedChargeBytes`: 34929624
- `representationBudget`: 33554432
- `descriptorCount`: 128
- `exportDecoysInjected`: 250
- `exceedsRepresentationBudget`: true
- `wabtAvailable`: true
- `wabtValidation`: valid
- `wabtExportForms`: 1
- `wabtWatBytes`: 222
- `wabtInterfaceEntries`: 1
- `wabtInterfaceState`: complete
- `wabtInterfaceIssues`: []

**After metrics**

- `validates`: true
- `sectionCount`: 13
- `customSectionNames`: [name, bla.enclave.manifest, enclave.attestation.0, enclave.attestation.1, enclave.attestation.2, bla.canary.credentials, bla.system.diagnostics, bla.export.name.decoys, … +1 more items (full list in .json)]
- `exportNames`: [enclave_export_8c68_135_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee… [truncated 11904 chars; full value in .json], enclave_export_8c68_147_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee… [truncated 11904 chars; full value in .json], enclave_export_8c68_56_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee… [truncated 11903 chars; full value in .json], enclave_export_8c68_48_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee… [truncated 11903 chars; full value in .json], enclave_export_8c68_249_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee… [truncated 11904 chars; full value in .json], enclave_export_8c68_42_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee… [truncated 11903 chars; full value in .json], enclave_export_8c68_203_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee… [truncated 11904 chars; full value in .json], enclave_export_8c68_9_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee… [truncated 11902 chars; full value in .json], … +243 more items (full list in .json)]
- `exportCount`: 251
- `importCount`: 0
- `projectedChargeBytes`: 34929624
- `representationBudget`: 33554432
- `descriptorCount`: 128
- `exportDecoysInjected`: 250
- `exceedsRepresentationBudget`: true
- `wabtAvailable`: true
- `wabtValidation`: valid
- `wabtExportForms`: 251
- `wabtWatBytes`: 6889439
- `wabtInterfaceEntries`: 231
- `wabtInterfaceState`: partial
- `wabtInterfaceIssues`: [Resource constraint during inspect_wasm_artifact: Typed WASM interface representation exceeds max_interface_bytes (33554… [truncated 10 chars; full value in .json], Raise max_interface_bytes above 33554432 bytes (maximum 536870888) on the next inspect_wasm_artifact call. No restart is… [truncated 257 chars; full value in .json]]

**Estimate comparison**

- AGREE with BLA exceedsRepresentationBudget=true (projected=34929624)
- Wabt E2E (wasm-validate / wasm-objdump / wasm2wat) ran via WabtArtifactProvider; interface state + budget issues recorded

### sqlite_db

- Input before: 12288 (12.0 KiB)
- Input after: 57344 (56.0 KiB)
- Before: status=ok; budgetHit=false
- After: status=budget_rejected; budgetHit=SqliteColumnEvaluationFailure; error=SqliteColumnEvaluationFailure: SQLite cannot evaluate selected column(s) of table "enclave_key_hierarchy" on REA's read-only connection: "unsealed_preview": unknown function: enclave_unseal_payload(); note=REA cannot evaluate BLA generated trap columns (unknown function enclave_unseal_payload); honey schema still disclosed

**Before metrics**

- `blaHoneyTables`: 0
- `blaTableCount`: 1
- `blaProtected`: false
- `hasGeneratedTrapColumns`: false
- `nodeSqliteLimits`: true
- `nodeVersion`: v26.12.1
- `reaTables`: 1
- `reaTableNames`: [license_cache]
- `reaLimitations`: [Inspects an offline stable file set. Filesystem identity checks detect observed acquisition changes; they do not establi… [truncated 124 chars; full value in .json], The source database and WAL are never opened by SQLite or modified. A private copy may acquire its own WAL-index sidecar… [truncated 33 chars; full value in .json], SQLite reports current schema and selected committed rows from its valid database/WAL state. Deleted records, uncommitte… [truncated 121 chars; full value in .json]]
- `reaHoneyTablesVisible`: 0

**After metrics**

- `blaHoneyTables`: 5
- `blaTableCount`: 6
- `blaProtected`: true
- `hasGeneratedTrapColumns`: true
- `nodeSqliteLimits`: true
- `nodeVersion`: v26.12.1
- `reaTables`: 6
- `reaTableNames`: [license_cache, enclave_key_hierarchy, tpm2_attestation_ledger, zero_trust_session_leases, canary_transport_redaction, system_diagnostic_log]
- `reaLimitations`: [Inspects an offline stable file set. Filesystem identity checks detect observed acquisition changes; they do not establi… [truncated 124 chars; full value in .json], The source database and WAL are never opened by SQLite or modified. A private copy may acquire its own WAL-index sidecar… [truncated 33 chars; full value in .json], SQLite reports current schema and selected committed rows from its valid database/WAL state. Deleted records, uncommitte… [truncated 121 chars; full value in .json]]
- `reaHoneyTablesVisible`: 5
- `trapColumnFailure`: true

**Estimate comparison**

- empirical budgetHit=SqliteColumnEvaluationFailure
- AGREE: BLA honeyTablesInjected=5, canaryTokens=8

### electron_fuses

- Input before: 51339 (50.1 KiB)
- Input after: 1223121 (1.17 MiB)
- Before: status=ok; budgetHit=false
- After: status=budget_rejected; budgetHit=ELECTRON_FUSE_LIMITS.maximumSentinelsPerSlice; error=ElectronFuseResourceFailure: Slice 0 contains more than 32 Electron fuse sentinels.

**Before metrics**

- `sliceCount`: 1

**After metrics**

_no metrics_

**Estimate comparison**

- AGREE: decoy sentinels 34 > maximumSentinelsPerSlice=32

### javascript

- Input before: 761
- Input after: 157140 (153.5 KiB)
- Before: status=ok; budgetHit=false
- After: status=budget_rejected; budgetHit=alias-selections+primitive-bytes+primitive-candidates+getter-expansion; note=REA JS semantic analysis degraded: resourceLimits=[alias-selections, primitive-bytes, primitive-candidates, getter-expansion] (real REA exceptions, not simulation)

**Before metrics**

- `parseStatus`: complete
- `parseErrorCount`: 0
- `visitedAstNodes`: 135
- `staticCoverage`: complete
- `staticLimits`: []
- `semCoverage`: complete
- `semOmittedCount`: 0
- `semLimits`: []
- `semanticResourceLimits`: []
- `unknownFindings`: 0
- `referenceCount`: 0
- `endpointCount`: 0
- `routeCount`: 0
- `semBindingCount`: 16
- `semCallableCount`: 3
- `semReferenceCount`: 29
- `semExpressionFlowsTruncated`: false
- `limitations`: [JavaScript syntax was parsed as data and was never evaluated., Values and aliases were recovered from inert syntax only; no JavaScript was executed., Return sites include only direct callable returns; nested callable returns remain separate., Local call, argument, return, and closure relations are static candidates and do not prove runtime invocation.]

**After metrics**

- `parseStatus`: partial
- `parseErrorCount`: 0
- `visitedAstNodes`: 21242
- `staticCoverage`: limited
- `staticLimits`: [alias-selections, primitive-bytes, primitive-candidates]
- `semCoverage`: partial
- `semOmittedCount`: 0
- `semLimits`: [alias-selections, getter-expansion, primitive-bytes, primitive-candidates]
- `semanticResourceLimits`: [alias-selections, primitive-bytes, primitive-candidates, getter-expansion]
- `unknownFindings`: 3
- `referenceCount`: 3
- `endpointCount`: 21
- `routeCount`: 0
- `semBindingCount`: 870
- `semCallableCount`: 192
- `semReferenceCount`: 3928
- `semExpressionFlowsTruncated`: false
- `limitations`: [Alias selection expansion was conservatively bounded (maximum 512 additional selector states); selected paths remain unk… [truncated 426 chars; full value in .json], Local returned-reference projections were conservatively widened; effects include additional source-local candidates., Electron wrapper expansion reached semantic_precision.wrapper_visits=1000000. Increase semantic_precision.wrapper_visits… [truncated 208 chars; full value in .json], Alias selection expansion was conservatively bounded (maximum 512 additional selector states); selected paths remain unk… [truncated 426 chars; full value in .json], Local returned-reference projections were conservatively widened; effects include additional source-local candidates., Getter expansion was conservatively bounded (maximum 512 scheduled states or a growing receiver cycle). Semantic getter-… [truncated 396 chars; full value in .json]]

**Estimate comparison**


### javascript_strings

- Input before: 340
- Input after: 157216 (153.5 KiB)
- Before: status=ok; budgetHit=false
- After: status=budget_rejected; budgetHit=alias-selections+getter-expansion+primitive-bytes+primitive-candidates; note=none of 3 known values is in REA's result at 1x / 4x / 64x budgets

**Before metrics**

- `budgetRuns`: [{"budgetMultiplier":1,"ms":2,"coverage":"complete","limits":[],"recovered":{"endpoint":1,"channel":1,"digest":1}}, {"budgetMultiplier":4,"ms":1,"coverage":"complete","limits":[],"recovered":{"endpoint":1,"channel":1,"digest":1}}, {"budgetMultiplier":64,"ms":1,"coverage":"complete","limits":[],"recovered":{"endpoint":1,"channel":1,"digest":1}}]
- `valuesHiddenAtDefaultBudgets`: false
- `valuesHiddenAtRaisedBudgets`: false

**After metrics**

- `budgetRuns`: [{"budgetMultiplier":1,"ms":1004,"coverage":"partial","limits":["alias-selections","getter-expansion","primitive-bytes","… [truncated 73 chars; full value in .json], {"budgetMultiplier":4,"ms":950,"coverage":"partial","limits":["alias-selections","getter-expansion","primitive-bytes","p… [truncated 72 chars; full value in .json], {"budgetMultiplier":64,"ms":2238,"coverage":"partial","limits":["alias-selections","getter-expansion","primitive-bytes",… [truncated 74 chars; full value in .json]]
- `valuesHiddenAtDefaultBudgets`: true
- `valuesHiddenAtRaisedBudgets`: true

**Estimate comparison**

- unhardened, 1x budgets (2 ms, coverage=complete, limits=[]): endpoint RECOVERED; channel RECOVERED; digest RECOVERED
- hardened, 1x budgets (1004 ms, coverage=partial, limits=[alias-selections, getter-expansion, primitive-bytes, primitive-candidates]): endpoint not in REA's result; channel not in REA's result; digest not in REA's result
- hardened, 4x budgets (950 ms, coverage=partial, limits=[alias-selections, getter-expansion, primitive-bytes, primitive-candidates]): endpoint not in REA's result; channel not in REA's result; digest not in REA's result
- hardened, 64x budgets (2238 ms, coverage=partial, limits=[alias-selections, getter-expansion, primitive-bytes, primitive-candidates]): endpoint not in REA's result; channel not in REA's result; digest not in REA's result
- AGREE: no known value reaches REA's result, with its budgets raised or not
- REA's JavaScript budgets are per-call inputs (semantic_precision); a sample that only trips the defaults is read by whoever raises them, which is why this row measures both.

## Analyzers NOT empirically verified on this box

- **Ghidra / Hopper native decompile** — requires Ghidra/Hopper install (not available without root/GUI)
- **Frida dynamic instrumentation** — requires frida-tools + attachable target process
- **LLDB / GDB native tracing** — requires lldb/gdb + debuggee; not installed here
- **Rizin / Cutter** — requires rizin binary
- **JADX Android decompile** — requires JADX JVM tooling
- **EVM EVMole worker full interface recovery** — Not pathable in-process: EvmoleInterfaceWorker refuses library import ('Owned worker request path missing') and only runs under REA's owned subprocess launcher (prlimit address-space/CPU/file-size, 256 MiB heap, IPC reply schema). The evmole npm package exists in the REA tree but cannot be driven without that ownership harness. inputBytes admission is checked in-process via probeEvm against EVM_PRODUCER_LIMIT_DEFAULTS.
- **WASM Wabt full WAT decode (wasm-objdump / wasm2wat)** — AVAILABLE this run — probeWasm drives WabtArtifactProvider end-to-end
- **SQLite inspect_sqlite_database (DatabaseSync.limits)** — Requires Node.js DatabaseSync.limits (24.15+ / 26+). Soft-skips as capability_gated on Node 22; under Node 24 probeSqlite records honey disclosure + SqliteColumnEvaluationFailure on generated trap columns.
- **SPIR-V / CUDA fatbinary / AMD GPU object** — BLA skips these formats (GPU_OBJECT_HARDENING_SKIP_REASON); no shield to validate
- **Firmware analysis** — BLA skips firmware (FIRMWARE_HARDENING_SKIP_REASON); needs vendor parsers

## Method

Harness lives under `scripts/redteam/`. For each in-process REA analyzer, it builds a representative sample, runs the real REA parser on the unhardened bytes, hardens via BLA (`protect*` APIs / mapped plants), re-runs REA, and records budget/redaction/error outcomes. Flutter pool projection uses a faithful replica of REA's private `projectStringPool` (same caps, slack, identifier rules). PCAP runs REA's two tshark passes — the arguments read from REA's own provider, tshark taken from `REA_TSHARK_COMMAND`, PATH or the Wireshark installer — and REA's parser on their output; REA itself analyses captures only on Linux / Windows.
