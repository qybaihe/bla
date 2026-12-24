import type { DefenseCoverageContract } from "./coverage-contract.js";

export type ArtifactFormat =
  | "javascript"
  | "typescript"
  | "electron-asar"
  | "sourcemap"
  | "html-bundle"
  | "wasm"
  | "python-source"
  | "python-pyc"
  | "native-elf"
  | "native-macho"
  | "native-pe"
  | "dotnet-managed"
  | "apple-plist"
  | "jvm-class"
  | "sqlite"
  | "model-safetensors"
  | "model-gguf"
  | "android-dex"
  | "il2cpp-metadata"
  | "archive-zip"
  | "android-apk"
  | "erlang-beam"
  | "evm-bytecode"
  | "pcap-capture"
  | "gpu-ptx"
  | "firmware-uf2"
  | "directory"
  | "unknown";

export type ProtectionIntensity = "stealth" | "balanced" | "maximum" | "bankrupt";

export type ReaAttackVectorId =
  | "js-static-semantics"
  | "electron-ipc-bridge"
  | "electron-fuses-inspection"
  | "runtime-cdp-frida-reconciliation"
  | "js-route-rpc-inventory"
  | "sourcemap-recovery"
  | "call-graph-tracing"
  | "obligation-ledger-cloning"
  | "wasm-wat-interface"
  | "python-pyc-marshal"
  | "native-go-buildinfo"
  | "native-rust-auditable"
  | "native-decompiler-pseudocode"
  | "flutter-dart-aot-snapshot"
  | "dotnet-managed-budget"
  | "apple-plist-budget"
  | "jvm-bytecode-decompilation"
  | "sqlite-database-inspection"
  | "model-artifact-inspection"
  | "android-dex-il2cpp-inspection"
  | "archive-inventory"
  | "asar-header-admission"
  | "asar-sidecar-entangle"
  | "wasm-sidecar-entangle"
  | "pyc-sidecar-entangle"
  | "gguf-sidecar-entangle"
  | "safetensors-sidecar-entangle"
  | "dex-sidecar-entangle"
  | "sqlite-sidecar-entangle"
  | "erlang-beam-inspection"
  | "evm-bytecode-inspection"
  | "pcap-capture-inspection"
  | "gpu-ptx-inspection"
  | "uf2-firmware-inspection"
  | "bun-standalone-module-graph";

export interface ExposedSymbolOrModule {
  readonly id: string;
  readonly name: string;
  readonly kind:
    | "function"
    | "class"
    | "export"
    | "ipc-channel"
    | "route"
    | "rpc-endpoint"
    | "wasm-export"
    | "pyc-code-object"
    | "native-symbol"
    | "metadata-section"
    | "sourcemap-source"
    | "sqlite-table"
    | "model-tensor"
    | "electron-fuse"
    | "dex-class";
  readonly location: string;
  readonly riskLevel: "critical" | "high" | "medium" | "low";
  readonly reaToolUsed: string;
  readonly estimatedTokensToReconstruct: number;
  readonly estimatedCostUsd: number;
  readonly reason: string;
}

export interface ReaSemanticSimulationResult {
  readonly parseStatus: "complete" | "recovered" | "partial" | "failed";
  readonly examinationStatus: "complete" | "limited";
  readonly triggeredResourceLimits: readonly string[];
  readonly semanticUncertainties: readonly string[];
  readonly visitedAstNodes: number;
  readonly totalFunctions: number;
  readonly decoyFunctionsDetectedAsReal: number;
  readonly staticStringsResolved: number;
  readonly staticStringsOpaque: number;
  readonly ipcChannelsTotal: number;
  readonly ipcChannelsPairedUniquely: number;
  readonly ipcChannelsAmbiguousOrDynamic: number;
  readonly routesDiscovered: number;
  readonly decoyRoutesHarvested: number;
  readonly obligationLedgerNodes: number;
  readonly architecturalChaffPayloads: number;
}

export interface AgentCostEstimate {
  readonly modelName: string;
  readonly estimatedInputTokens: number;
  readonly estimatedOutputTokens: number;
  readonly estimatedMcpToolCalls: number;
  readonly estimatedWallClockSeconds: number;
  readonly estimatedCostUsd: number;
  readonly contextWindowOverflowProbability: number;
  readonly outcomeVerdict:
    | "TRIVIAL_CLONE"
    | "MODERATE_EFFORT"
    | "HIGH_FRICTION"
    | "AGENT_HALLUCINATION_AND_BANKRUPTCY";
}

export interface AuditReport {
  readonly targetPath: string;
  readonly detectedFormat: ArtifactFormat;
  /**
   * Distinct artifact formats discovered while walking a directory target.
   * Present only when `detectedFormat === "directory"`; consumers that cap a
   * directory's score use every member format, not the directory sentinel.
   */
  readonly detectedFormats?: readonly ArtifactFormat[];
  readonly sha256: string;
  readonly byteSize: number;
  readonly timestamp: string;
  readonly exposureScore: number; // 0 (fully shielded) to 100 (completely exposed to REA)
  readonly protectionStatus: "UNPROTECTED" | "PARTIALLY_SHIELDED" | "BLA_PROTECTED";
  readonly reaSimulation: ReaSemanticSimulationResult;
  readonly exposedItems: readonly ExposedSymbolOrModule[];
  readonly vulnerableReaVectors: readonly ReaAttackVectorId[];
  readonly agentEstimates: readonly AgentCostEstimate[];
  readonly headlineWarning: string;
  readonly recommendedCommand: string;
  /** Entries skipped while walking a directory tree (depth/entry/file-size bounds). */
  readonly walkSkipped?: { directories: number; files: number; bytes: number };
  /**
   * Nested artifacts discovered inside a directory audit whose bytes could not
   * be audited (malformed or unreadable). Present only when the report is
   * therefore not complete; `reaSimulation.parseStatus` is `"partial"`.
   */
  readonly unreadableFiles?: readonly string[];
  /**
   * Machine-readable statement of what this audit does and does not guarantee
   * (client-artifact scope only; no confidentiality or access-control claim).
   */
  readonly coverageContract?: DefenseCoverageContract;
}

export interface ProtectionOptions {
  readonly inputPath: string;
  readonly outputPath?: string;
  readonly inPlace?: boolean;
  readonly intensity?: ProtectionIntensity;
  readonly seed?: string | number;
  readonly tarpitDecoyCount?: number;
  readonly tarpitDepth?: number;
  readonly chaffPayloads?: boolean;
  readonly breakSemanticBudgets?: boolean;
  readonly protectElectronIpc?: boolean;
  readonly injectRouteMirage?: boolean;
  readonly honeySourceMaps?: boolean;
  readonly runtimeDeception?: boolean;
  /**
   * When true, embed opt-in risky LLM directive layers (fake COPPA/medical notices,
   * dual-use imitation vocabulary, in-band AI chat markers). Default false.
   */
  readonly llmDirectives?: boolean;
  /**
   * When true, activate weave-decoy entanglement: JS AST weave (always) plus
   * structural Python customer-def weave (shared-slot + opaque-false decoy xref).
   * When false, Python stays warm-init-only. Default false.
   */
  readonly weaveDecoys?: boolean;
  /**
   * Opt-in self-seal / sibling-module integrity binding for JS/Node targets (issue #40.5).
   * When true, harden/protect inject a self-integrity preamble and entangle the opaque seed.
   */
  readonly selfSeal?: boolean;
  /**
   * Opt-in browser-safe self-seal ("self-defending") for browser bundles and
   * Electron renderer scripts (Wave 4b). Uses only web primitives
   * (`Function.prototype.toString`, `fetch`, `crypto.subtle`) and folds the
   * measurement into the opaque seed so tampering flips opaque predicates and
   * corrupts masked strings. Default false. Raises tamper cost; cannot provide
   * white-box secrecy in a client-side JS engine.
   */
  readonly browserSelfSeal?: boolean;
  /**
   * Browser self-seal measurement mode: `"sync-tostring"` (default, synchronous,
   * works for classic scripts / IIFE / CJS / ESM) or `"async-module"` (opt-in,
   * full-module digest via top-level `await` + `fetch(import.meta.url)`;
   * requires TLA-capable ESM and is refused on classic scripts / CommonJS).
   */
  readonly browserSelfSealMode?: "sync-tostring" | "async-module";
  /**
   * Project-level browser/Node classification supplied by `hardenProject` (which
   * sees the whole tree, including code-split chunks a single-file scan cannot
   * reach). When omitted, `protectTarget` classifies the file on its own.
   */
  readonly browserBundleHint?: boolean;
  /**
   * Development-only self-seal variant: keep sibling and self-digest checks but
   * drop the inspector / NODE_OPTIONS / Function#toString fingerprint so a
   * debugger can attach. Requires `selfSeal`.
   */
  readonly selfSealAllowInspector?: boolean;
  /**
   * WASM public ABI export names to keep when rename runs (issue #40.3).
   * At maximum/bankrupt every non-listed export is renamed by default —
   * preserving a stable ABI requires an explicit list.
   */
  readonly wasmPreserveExports?: readonly string[];
  /**
   * When true, allow protecting JS/TS that looks lane-independent (issue #40.1).
   * Default false: protect/defend/harden refuse such gates (red-blue round-1).
   */
  readonly allowLaneIndependentGates?: boolean;
  /**
   * When true, allow bankrupt harden/protect despite plaintext/reversible seal
   * sidecars (red-blue round-2). Default false — refuse.
   */
  readonly allowPlaintextSeal?: boolean;
  /**
   * When true, allow bankrupt harden/protect despite clear WASM param/cipher
   * ASCII carriers (R3PARM/R3CIPH/R2SEAL-class; red-blue round-3). Default false — refuse.
   */
  readonly allowWasmClearParamCarriers?: boolean;
  /**
   * When true, keep stable `__vaultPanelDerive_*` ABI (skip rewrite/refuse).
   * Default false — maximum/bankrupt rewrite to seed-stable `_blaPd_*` (red-blue round-3).
   */
  readonly allowStablePanelDeriveAbi?: boolean;
  /**
   * When true, allow bankrupt harden/protect despite JS AES wrap-key +
   * create*iv + fixed sealed-hdr unwrap footguns (red-blue round-4). Default false — refuse.
   * This is a gate only — not white-box AES.
   */
  readonly allowJsAesUnwrap?: boolean;
  /**
   * When true, allow bankrupt harden/protect despite panel deriveLocal +
   * plaintext panelTokenSha256 offline-oracle packaging (red-blue round-4). Default false — refuse.
   */
  readonly allowPanelOfflineOracle?: boolean;
  /**
   * When true, allow bankrupt harden/protect despite JS←WASM hydrate memory
   * dumps of salt/rounds/cipher (red-blue round-5). Default false — refuse.
   */
  readonly allowJsWasmHydrateDump?: boolean;
  /** Red/blue round-6: allow WASM XOR-mask-beside-blob entitlement packs under bankrupt/maximum. */
  readonly allowWasmXorMaskSidecar?: boolean;
  readonly allowWasmSealXorKnownPlaintext?: boolean;
  /** Lab-only: allow leaked SOLUTION/dotenv/private-key/debug-symbol files in release tree. */
  readonly allowReleaseHygieneLeak?: boolean;
  /**
   * Optional sibling paths for self-seal when `selfSeal` is true (multi-artifact harden).
   * Relative paths are resolved from the protected module's directory at runtime.
   */
  readonly selfSealSiblingPaths?: readonly string[];
  /**
   * Opt-in sidecar/entry entanglement (issue #40 / Direction-3). When true and
   * `sidecarEntanglePaths` is non-empty, JS/Python protect inserts a strip⇒fail
   * preamble and WASM protect plants a `bla.sidecar.v1` custom-section note
   * that re-measures sibling sidecar bytes. OFF by default.
   */
  readonly sidecarEntangle?: boolean;
  /**
   * Sibling sidecar paths (relative to the protected module dir, or absolute)
   * measured by the strip⇒fail preamble when `sidecarEntangle` is true.
   */
  readonly sidecarEntanglePaths?: readonly string[];
  /** Soft-fold mismatch into opaque seed instead of hard throw. Default false. */
  readonly sidecarEntangleSoftFold?: boolean;
  /**
   * SQLite only, opt-in. The honey tables' generated columns call a function
   * no stock connection has, so a row read of those tables fails for an
   * inspector — and so do `PRAGMA integrity_check`, `VACUUM` and a
   * dump/restore for the application itself. Default false: decoy columns
   * every SQLite build can evaluate.
   */
  readonly sqliteEvalTrap?: boolean;
}

export interface ProtectionMetrics {
  readonly originalBytes: number;
  readonly protectedBytes: number;
  readonly decoyFunctionsInjected: number;
  readonly fakeCrossReferencesCreated: number;
  readonly primitiveCandidateBranchesCreated: number;
  readonly aliasSelectionStatesCreated: number;
  readonly ipcAmbiguitySitesInjected: number;
  readonly decoyRoutesInjected: number;
  readonly chaffPayloadsEmbedded: number;
  /**
   * Exact deception-suite node total for JS-family artifacts (all twelve
   * deception families). Zero/absent for formats without a deception
   * suite. This is the complete count; the narrower counters above each
   * map only a subset of it.
   */
  readonly deceptionNodesInjected?: number;
  readonly honeySourceMapsGenerated: number;
  /** Inline `<script>` bodies the AST shield threw on and shipped unchanged — surfaced so partial HTML protection is never silent. */
  readonly inlineScriptsFailed: number;
  readonly binarySectionsPatched: number;
}

export interface ProtectionResult {
  readonly inputPath: string;
  readonly outputPath: string;
  readonly detectedFormat: ArtifactFormat;
  readonly intensity: ProtectionIntensity;
  /** Present when protect was called with weaveDecoys:true (Python customer-def weave active). */
  readonly weaveDecoys?: boolean;
  /** Set when weaveDecoys was requested but the artifact's version has no bytecode weaver. */
  readonly weaveSkipReason?: string;
  /** Present when protect was called with selfSeal:true (JS self-integrity binding active). */
  readonly selfSeal?: boolean;
  /** True when the browser-safe self-seal was installed and finalized (Wave 4b). */
  readonly browserSelfSealEnabled?: boolean;
  /** Mode of the installed (or requested, when skipped) browser self-seal. */
  readonly browserSelfSealMode?: "sync-tostring" | "async-module";
  /** Exact reason a requested browser self-seal was not installed (never credited). */
  readonly browserSelfSealSkipped?: string;
  /** Present when protect applied sidecar entry entanglement (strip⇒fail preamble). */
  readonly sidecarEntangle?: boolean;
  /**
   * Requested `sidecarEntanglePaths` entries that could not be bound (missing,
   * not a regular file, or unreadable). Their bytes were NOT folded into the
   * strip⇒fail digest, so the applied entanglement covers fewer siblings than
   * were requested. Absent when every requested path was bound.
   */
  readonly sidecarEntangleSkipped?: readonly string[];
  /** Present when a same-directory Node CJS or ESM WASM loader was auto-wired with the load-time hook. */
  readonly wasmSidecarLoaderHookApplied?: boolean;
  /** Present when a same-directory Python loader was auto-wired with the `.pyc` import-time hook. */
  readonly pycSidecarLoaderHookApplied?: boolean;
  /** Present when a same-directory Python loader was auto-wired with the GGUF load-time hook. */
  readonly ggufSidecarLoaderHookApplied?: boolean;
  /** Present when a same-directory Python loader was auto-wired with the Safetensors load-time hook. */
  readonly safetensorsSidecarLoaderHookApplied?: boolean;
  /** Present when a same-directory Python loader was auto-wired with the SQLite load-time hook. */
  readonly sqliteSidecarLoaderHookApplied?: boolean;
  /** Present when WASM export rename actually rewrote at least one non-preserved export (#40.3). */
  readonly wasmExportRenameApplied?: boolean;
  /**
   * The rename map behind `wasmExportRenameApplied` (`from` → `to`). Code that
   * calls a renamed export by its old name no longer works: update the call
   * sites from this map, or keep the names with `wasmPreserveExports`.
   */
  readonly wasmExportRenames?: readonly {
    readonly from: string;
    readonly to: string;
    readonly kind: string;
  }[];
  /** Present when WASM export-section order was seed-shuffled (red-blue round-11). */
  readonly wasmExportOrderShuffled?: boolean;
  /** Count of long-name decoy export aliases injected (red-blue round-10/12 hygiene). */
  readonly wasmExportDecoysInjected?: number;
  readonly seed: string;
  readonly originalSha256: string;
  readonly protectedSha256: string;
  /** Set when the format shield recognised the container but planted nothing (e.g. a plist whose root is not a dictionary). */
  readonly protectionSkipped?: string;
  /**
   * Things the caller has to know about the emitted artifact even though the
   * shield applied: a container that exceeds a deployment limit, for instance a
   * runtime past the EIP-170 code-size cap, which is hardened but cannot be
   * deployed. Present only when there is something to say.
   */
  readonly protectionWarnings?: readonly string[];
  readonly metrics: ProtectionMetrics;
  readonly counteredReaVectors: readonly ReaAttackVectorId[];
  readonly beforeAudit: AuditReport;
  readonly afterAudit: AuditReport;
  readonly elapsedMs: number;
}

export interface VerificationCheck {
  readonly id: string;
  readonly name: string;
  readonly targetReaComponent: string;
  readonly passed: boolean;
  readonly details: string;
  /** Where a before/after metric's baseline came from; absent when not applicable. */
  readonly baselineSource?: "measured" | "assumed";
}

/** Soft-cap annotation when known product gaps still apply (issue #40.6). */
export interface DefenseScoreGapAnnotation {
  readonly id: string;
  readonly summary: string;
  readonly scoreCap: number;
}

export interface VerificationAgentAction {
  readonly id: string;
  readonly priority: "high" | "medium";
  readonly reason: string;
  readonly instruction: string;
  readonly recommendedMcpTool: string;
  readonly recommendedArgs?: Readonly<Record<string, unknown>>;
}

export interface VerificationReport {
  readonly targetPath: string;
  readonly originalPath?: string;
  readonly detectedFormat: ArtifactFormat;
  /** Structural Counter-REA checks only; not an executable runtime-parity verdict. */
  readonly overallPassed: boolean;
  readonly verificationScope?: "counter-rea-structural";
  /** Static inspection does not execute original and protected programmes. */
  readonly runtimeEquivalence?: {
    readonly status: "not-tested";
    readonly reason: string;
  };
  /** Soft-capped Counter-REA gate score (0–100). Not a preimage-hardness claim. */
  readonly defenseScore: number;
  /** Raw gate score before honesty soft-caps (issue #40.6). */
  readonly defenseScoreRaw?: number;
  /** Known gaps that annotated / capped the score. */
  readonly defenseScoreGaps?: readonly DefenseScoreGapAnnotation[];
  /** Fixed disclaimer: score ≠ preimage hardness. */
  readonly defenseScoreDisclaimer?: string;
  /** Actionable follow-up steps for host coding agents to raise defenseScore or fix failed checks. */
  readonly agentActions?: readonly VerificationAgentAction[];
  readonly checks: readonly VerificationCheck[];
  readonly tokenAmplificationFactor: number;
  readonly costAmplificationFactor: number;
  readonly obligationGraphExpansionFactor: number;
  /** True only with actual executable before/after parity evidence; static verify returns false. */
  readonly functionalIntegrityVerified: boolean;
  /**
   * Machine-readable statement of what this verification does and does not
   * guarantee (client-artifact scope only; server authorization is external).
   */
  readonly coverageContract?: DefenseCoverageContract;
}

/**
 * Raw outcome of spawning the user's post-apply smoke command with
 * `shell: false` in the project root.
 */
export interface SmokeCommandResult {
  /** Parsed argv that was spawned (`argv[0]` is the executable). */
  readonly argv: readonly string[];
  /** Effective timeout in milliseconds. */
  readonly timeoutMs: number;
  /** Wall-clock duration of the child process in milliseconds. */
  readonly durationMs: number;
  /**
   * Exit code when the child exited normally; `null` when it was killed
   * (timeout / abort) or could not be spawned.
   */
  readonly exitCode: number | null;
  /** Signal that terminated the child, when applicable. */
  readonly signal?: string;
  /** True when the command exceeded `timeoutMs` and its process tree was killed. */
  readonly timedOut: boolean;
  /** True when an `AbortSignal` cancelled the smoke command. */
  readonly aborted?: boolean;
  /** Spawn or cancellation error message. */
  readonly error?: string;
  /** Bounded, terminal-sanitized tail of combined stdout + stderr. */
  readonly outputTail?: string;
  /** True when combined stdout + stderr exceeded the capture tail budget. */
  readonly outputTruncated?: boolean;
}

/**
 * Outcome of the opt-in post-apply smoke-test gate (`bla harden --apply --smoke-cmd`).
 * A passing smoke command is a user-chosen probe, never a proof of equivalence:
 * it never sets `functionalIntegrityVerified: true`.
 */
export interface HardenSmokeReport {
  /** Always true when the smoke gate ran. */
  readonly ran: true;
  /** Parsed argv spawned with `shell: false` in the project root. */
  readonly argv: readonly string[];
  /** Effective timeout in milliseconds. */
  readonly timeoutMs: number;
  /** Wall-clock duration of the smoke command in milliseconds. */
  readonly durationMs: number;
  /** Child exit code (`0` on pass), or `null` when killed or not spawned. */
  readonly exitCode: number | null;
  /** Signal that terminated the child, when applicable. */
  readonly signal?: string;
  /** True when the child exceeded `timeoutMs` and its process tree was killed. */
  readonly timedOut: boolean;
  /** True when a non-zero exit, timeout, abort, or spawn error triggered rollback. */
  readonly rolledBack: boolean;
  /**
   * Present when `rolledBack` is true: true only when `restoreAppliedOriginals`
   * restored every original (and removed every apply-created file) without
   * error or skipped-modified files.
   */
  readonly rollbackVerified?: boolean;
  /** Underlying restore outcome when `rolledBack` is true. */
  readonly rollback?: {
    readonly status: "applied" | "planned" | "refused" | "failed" | "restored" | "nothing-to-restore";
    readonly reason?: string;
    readonly restored?: readonly string[];
    readonly removed?: readonly string[];
    readonly skippedModified?: readonly string[];
    readonly backupsKept?: boolean;
    readonly backupDirectory?: string;
  };
  /** Spawn or cancellation error message, when applicable. */
  readonly error?: string;
  /** Bounded, terminal-sanitized tail of combined stdout + stderr. */
  readonly outputTail?: string;
  /** True when combined stdout + stderr exceeded the capture tail budget. */
  readonly outputTruncated?: boolean;
}

export interface ShowcaseCaseResult {
  readonly id: string;
  readonly title: string;
  readonly reaShowcaseReference: string;
  readonly format: ArtifactFormat;
  readonly before: {
    readonly exposureScore: number;
    readonly examinationStatus: "complete" | "limited";
    readonly obligationNodes: number;
    readonly estimatedTokens: number;
    readonly estimatedCostUsd: number;
    readonly estimatedSeconds: number;
    readonly agentOutcome: string;
  };
  readonly after: {
    readonly exposureScore: number;
    readonly examinationStatus: "complete" | "limited";
    readonly triggeredLimits: readonly string[];
    readonly obligationNodes: number;
    readonly estimatedTokens: number;
    readonly estimatedCostUsd: number;
    readonly estimatedSeconds: number;
    readonly agentOutcome: string;
  };
  readonly tokenMultiplier: number;
  readonly costMultiplier: number;
  readonly functionalCheckPassed: boolean;
}

export interface BenchmarkReport {
  readonly timestamp: string;
  readonly blaVersion: string;
  readonly cases: readonly ShowcaseCaseResult[];
  /**
   * Suite verdict: true only when every case passed its functional check. The
   * CLI exit code already derives this; JSON and MCP consumers had no field to
   * read it from, so a failed run looked like a successful one in `--json`.
   */
  readonly overallPassed: boolean;
  /** Cases whose functional check failed, so a caller can name them. */
  readonly failedCaseIds: readonly string[];
  /**
   * Targets that were not run on this host (for example SQLite when
   * `node:sqlite` is unavailable). Optional for compatibility with library
   * consumers that construct older reports; the runner always emits it.
   */
  readonly skippedCaseIds?: readonly string[];
  /**
   * True only when every advertised showcase target ran. Optional for
   * compatibility; an absent value means an older producer did not report
   * suite completeness.
   */
  readonly suiteComplete?: boolean;
  readonly aggregateTokenMultiplier: number;
  readonly aggregateCostMultiplier: number;
}
