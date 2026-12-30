import { resolve } from "node:path";
import { leadingAgentEstimate } from "../core/token-estimator.js";
import { BLA_IDENTITY } from "../identity.js";
import {
  inspectReleaseExposure,
  type ReleaseExposureReport,
} from "../core/release-exposure.js";
import type {
  AuditReport,
  ProtectionIntensity,
  ProtectionResult,
  VerificationReport,
} from "../core/types.js";
import { REA_BUDGET_BREAKER_MATRIX } from "../shields/exhaustion/index.js";
import { auditTarget } from "./auditor.js";
import { lstatUnlinkedPath, protectTarget, writeFileAtomicSync } from "./protector.js";
import { verifyTarget } from "./verifier.js";
import {
  signManifestPayload,
  readManifestSigningKeyOrThrow,
} from "../core/manifest-signing.js";
import { verifyWeaveTarget } from "../shields/weave/weave-decoy.js";

export interface OneClickDefenseOptions {
  readonly inputPath: string;
  readonly outputPath?: string;
  readonly inPlace?: boolean;
  readonly intensity?: ProtectionIntensity;
  readonly seed?: string | number;
  readonly emitManifest?: boolean;
  /** Opt-in ed25519 signing of the stage-5 manifest. Requires emitManifest. */
  readonly signManifest?: boolean;
  /** Path to an ed25519 private key PEM used when signManifest is true. */
  readonly manifestSigningKeyPath?: string;
  readonly llmDirectives?: boolean;
  readonly weaveDecoys?: boolean;
  /** Emit honey source maps (CLI `--no-honey-maps` / `.blarc` `honeySourceMaps`). Default true. */
  readonly honeySourceMaps?: boolean;
  /**
   * Enforce Agent-First Closed Loop: refuse mechanical defense when source
   * files have not yet passed Host-Agent structural weave verification
   * (`bla_verify_weave`).
   */
  readonly requireAgentWeave?: boolean;
  /** Opt-in self-seal / sibling-module integrity binding for JS/Node (issue #40.5). */
  readonly selfSeal?: boolean;
  /** Opt-in browser-safe self-seal for browser bundles / renderer scripts (Wave 4b). */
  readonly browserSelfSeal?: boolean;
  /** Browser self-seal mode (`"sync-tostring"` default, `"async-module"` for TLA-capable ESM). */
  readonly browserSelfSealMode?: "sync-tostring" | "async-module";
  /** Project-level browser/Node verdict forwarded from `hardenProject`. */
  readonly browserBundleHint?: boolean;
  /** Development-only self-seal variant that lets a debugger attach. */
  readonly selfSealAllowInspector?: boolean;
  /** Opt-in sidecar/entry entanglement strip⇒fail for JS (issue #40). */
  readonly sidecarEntangle?: boolean;
  /** Sibling sidecar paths measured when sidecarEntangle is true. */
  readonly sidecarEntanglePaths?: readonly string[];
  readonly sidecarEntangleSoftFold?: boolean;
  /** WASM public ABI export names to preserve when rename runs (issue #40.3). */
  readonly wasmPreserveExports?: readonly string[];
  /** Allow lane-independent JS gates (issue #40.1). Default false. */
  readonly allowLaneIndependentGates?: boolean;
  /** Allow bankrupt despite plaintext/reversible seal sidecars (red-blue round-2). Default false. */
  readonly allowPlaintextSeal?: boolean;
  /** Allow bankrupt despite clear WASM param/cipher carriers (red-blue round-3). Default false. */
  readonly allowWasmClearParamCarriers?: boolean;
  /** Keep stable __vaultPanelDerive_* ABI (red-blue round-3). Default false — rewrite. */
  readonly allowStablePanelDeriveAbi?: boolean;
  /** Allow bankrupt despite JS AES wrap-key unwrap footguns (red-blue round-4). Default false. */
  readonly allowJsAesUnwrap?: boolean;
  /** Allow bankrupt despite panel offline-oracle packaging (red-blue round-4). Default false. */
  readonly allowPanelOfflineOracle?: boolean;
  /** Allow bankrupt despite JS←WASM hydrate param-dump (red-blue round-5). Default false. */
  readonly allowJsWasmHydrateDump?: boolean;
  readonly allowWasmXorMaskSidecar?: boolean;
  /** Allow bankrupt despite seal.revision XOR known-plaintext packs (red-blue round-7). Default false. */
  readonly allowWasmSealXorKnownPlaintext?: boolean;
  /** Lab-only: allow leaked SOLUTION/dotenv/private-key/debug-symbol files in release tree. Default false. */
  readonly allowReleaseHygieneLeak?: boolean;
  /** Sibling paths forwarded into self-seal when enabled (multi-artifact harden). */
  readonly selfSealSiblingPaths?: readonly string[];
  /** SQLite only, opt-in: evaluation-trap columns (see `ProtectionOptions.sqliteEvalTrap`). */
  readonly sqliteEvalTrap?: boolean;
}

export interface OneClickDefenseStageSummary {
  readonly stage:
    | "1-release-exposure-scan"
    | "2-preflight-rea-audit"
    | "3-exhaustion-and-deception-shield"
    | "4-counter-rea-invariant-verification"
    | "5-defense-attestation-manifest";
  readonly status: "passed" | "warn";
  readonly headline: string;
}

export interface OneClickDefenseReport {
  readonly blaVersion: string;
  readonly inputPath: string;
  readonly outputPath: string;
  readonly intensity: ProtectionIntensity;
  /** True when caller opted into weave-decoy labeling/hooks. */
  readonly weaveDecoys: boolean;
  /** True when caller opted into self-seal integrity binding. */
  readonly selfSeal: boolean;
  /** True when the browser-safe self-seal was installed and finalized (Wave 4b). */
  readonly browserSelfSeal: boolean;
  /** Mode of the installed (or requested, when skipped) browser self-seal. */
  readonly browserSelfSealMode?: "sync-tostring" | "async-module";
  /** Exact reason a requested browser self-seal was not installed. */
  readonly browserSelfSealSkipped?: string;
  /** True when caller opted into sidecar entry entanglement. */
  readonly sidecarEntangle: boolean;
  /** True when stage 5 emitted an ed25519-signed manifest. */
  readonly manifestSigned?: boolean;
  /** Success of the hardening pipeline and structural Counter-REA checks only. */
  readonly overallSuccess: boolean;
  readonly overallSuccessScope: "hardening-and-structural-checks";
  /** Customers must independently test executable runtime equivalence. */
  readonly runtimeEquivalence?: VerificationReport["runtimeEquivalence"];
  readonly stages: readonly OneClickDefenseStageSummary[];
  readonly releaseExposure: ReleaseExposureReport | null;
  readonly beforeAudit: AuditReport;
  readonly protection: ProtectionResult;
  readonly verification: VerificationReport;
  readonly manifestPath?: string;
  readonly exhaustionSummary: {
    readonly reaBudgetsTripped: readonly string[];
    readonly obligationLedgerNodesBefore: number;
    readonly obligationLedgerNodesAfter: number;
    readonly tokenAmplificationFactor: number;
    readonly costAmplificationFactor: number;
    readonly attackerEstimatedBillUsd: number;
  };
  readonly deceptionSummary: {
    readonly decoyFunctionsInjected: number;
    readonly fakeCrossReferencesCreated: number;
    readonly chaffAndEvidenceLuresEmbedded: number;
    readonly ipcAmbiguityAndObligationSites: number;
    readonly decoyRoutesAndGrpcMethods: number;
  };
}

/**
 * One-Click Agent Defense Hardening Pipeline (`bla defend <target>` / MCP `bla_defend`).
 *
 * Designed so that once an AI Coding Agent attaches BLA via `npx bla-agents@latest setup`,
 * a single command or MCP tool invocation runs the entire 5-stage Counter-REA defense loop:
 *   1. Read-only source-map & symbol exposure check (`inspectReleaseExposure`)
 *   2. Pre-flight multi-vector REA vulnerability & token-cost audit (`auditTarget`)
 *   3. Maximum/Bankrupt Resource-Exhaustion + Model-Misjudgment shield injection (`protectTarget`)
 *   4. Counter-REA mathematical & structural invariant verification (`verifyTarget`)
 *   5. Defense attestation manifest generation
 */
export function defendTarget(
  options: OneClickDefenseOptions,
  onOutput?: (path: string) => void,
): OneClickDefenseReport {
  const absInput = resolve(options.inputPath);
  lstatUnlinkedPath(absInput, options.inPlace === true);
  const intensity: ProtectionIntensity = options.intensity ?? "bankrupt";

  // Fail closed before any pipeline work when signing is requested.
  let manifestSigningKeyPem: string | undefined;
  if (options.signManifest === true) {
    if (options.emitManifest !== true) {
      throw new Error(
        "signManifest requires emitManifest — a manifest must be emitted before it can be signed.",
      );
    }
    manifestSigningKeyPem = readManifestSigningKeyOrThrow(options.manifestSigningKeyPath ?? "");
  }

  // Enforce Agent-First Closed Loop when requireAgentWeave is set
  if (options.requireAgentWeave === true) {
    const weaveVerify = verifyWeaveTarget(absInput);
    if (weaveVerify.files.length > 0 && !weaveVerify.overallPassed) {
      const actionDetails = weaveVerify.agentActions
        .slice(0, 5)
        .map((a) => `[${a.checkId}] ${a.instruction}`)
        .join("; ");
      throw new Error(
        `refused by require_agent_weave (weaveScore=${weaveVerify.weaveScore}/100): Host Agent must perform Stage 2 source surgery before bla_defend (${actionDetails || weaveVerify.summary})`,
      );
    }
  }

  // Stage 1: Release Exposure Scan (best-effort for local files/directories)
  let releaseExposure: ReleaseExposureReport | null = null;
  let releaseExposureError: string | undefined;
  try {
    releaseExposure = inspectReleaseExposure(absInput);
  } catch (err) {
    releaseExposure = null;
    releaseExposureError = err instanceof Error ? err.message : String(err);
  }

  // Stage 2: Pre-flight REA Audit
  const beforeAudit = auditTarget(absInput);

  // Stage 3: Inject Exhaustion + Deception Shield
  const protection = protectTarget({
    inputPath: absInput,
    ...(options.outputPath !== undefined ? { outputPath: options.outputPath } : {}),
    ...(options.inPlace !== undefined ? { inPlace: options.inPlace } : {}),
    intensity,
    ...(options.seed !== undefined ? { seed: options.seed } : {}),
    ...(options.llmDirectives !== undefined
      ? { llmDirectives: options.llmDirectives }
      : {}),
    ...(options.weaveDecoys !== undefined
      ? { weaveDecoys: options.weaveDecoys }
      : {}),
    ...(options.selfSeal !== undefined
      ? { selfSeal: options.selfSeal }
      : {}),
    ...(options.browserSelfSeal === true
      ? {
          browserSelfSeal: true,
          ...(options.browserSelfSealMode !== undefined
            ? { browserSelfSealMode: options.browserSelfSealMode }
            : {}),
          ...(options.browserBundleHint !== undefined
            ? { browserBundleHint: options.browserBundleHint }
            : {}),
        }
      : {}),
    ...(options.selfSealAllowInspector === true
      ? { selfSealAllowInspector: true }
      : {}),
    ...(options.wasmPreserveExports !== undefined && options.wasmPreserveExports.length > 0
      ? { wasmPreserveExports: options.wasmPreserveExports }
      : {}),
    ...(options.allowLaneIndependentGates === true
      ? { allowLaneIndependentGates: true }
      : {}),
    ...(options.allowPlaintextSeal === true ? { allowPlaintextSeal: true } : {}),
    ...(options.allowWasmClearParamCarriers === true
      ? { allowWasmClearParamCarriers: true }
      : {}),
    ...(options.allowStablePanelDeriveAbi === true
      ? { allowStablePanelDeriveAbi: true }
      : {}),
    ...(options.allowJsAesUnwrap === true ? { allowJsAesUnwrap: true } : {}),
    ...(options.allowPanelOfflineOracle === true
      ? { allowPanelOfflineOracle: true }
      : {}),
    ...(options.allowJsWasmHydrateDump === true
      ? { allowJsWasmHydrateDump: true }
      : {}),
    ...(options.allowWasmXorMaskSidecar === true
      ? { allowWasmXorMaskSidecar: true }
      : {}),
    ...(options.allowWasmSealXorKnownPlaintext === true
      ? { allowWasmSealXorKnownPlaintext: true }
      : {}),
    ...(options.allowReleaseHygieneLeak === true
      ? { allowReleaseHygieneLeak: true }
      : {}),
    ...(options.selfSealSiblingPaths !== undefined &&
    options.selfSealSiblingPaths.length > 0
      ? { selfSealSiblingPaths: options.selfSealSiblingPaths }
      : {}),
    ...(options.sqliteEvalTrap === true ? { sqliteEvalTrap: true } : {}),
    ...(options.sidecarEntangle !== undefined
      ? { sidecarEntangle: options.sidecarEntangle }
      : {}),
    ...(options.sidecarEntanglePaths !== undefined &&
    options.sidecarEntanglePaths.length > 0
      ? { sidecarEntanglePaths: options.sidecarEntanglePaths }
      : {}),
    ...(options.sidecarEntangleSoftFold === true
      ? { sidecarEntangleSoftFold: true }
      : {}),
    honeySourceMaps: options.honeySourceMaps !== false,
  }, onOutput);

  // Stage 4: Verify Counter-REA Invariants
  const verification = verifyTarget(protection.outputPath, absInput, {
    // For a directory the result describes bindings on protected members,
    // while verifyTarget operates on the directory as a single artifact.
    selfSealEnabled: protection.detectedFormat !== "directory" && protection.selfSeal === true,
    browserSelfSealEnabled:
      protection.detectedFormat !== "directory" && protection.browserSelfSealEnabled === true,
    sidecarEntangleEnabled: protection.sidecarEntangle === true,
    wasmExportRenameApplied: protection.wasmExportRenameApplied === true,
  });

  const afterEst = leadingAgentEstimate(protection.afterAudit.agentEstimates);
  const exhaustionSummary = {
    reaBudgetsTripped: protection.afterAudit.reaSimulation.triggeredResourceLimits,
    obligationLedgerNodesBefore:
      beforeAudit.reaSimulation.obligationLedgerNodes,
    obligationLedgerNodesAfter:
      protection.afterAudit.reaSimulation.obligationLedgerNodes,
    tokenAmplificationFactor: verification.tokenAmplificationFactor,
    costAmplificationFactor: verification.costAmplificationFactor,
    attackerEstimatedBillUsd: afterEst.estimatedCostUsd,
  };

  const deceptionSummary = {
    decoyFunctionsInjected: protection.metrics.decoyFunctionsInjected,
    fakeCrossReferencesCreated: protection.metrics.fakeCrossReferencesCreated,
    chaffAndEvidenceLuresEmbedded: protection.metrics.chaffPayloadsEmbedded,
    ipcAmbiguityAndObligationSites:
      protection.metrics.ipcAmbiguitySitesInjected,
    decoyRoutesAndGrpcMethods: protection.metrics.decoyRoutesInjected,
  };

  const baselineSkipped =
    (beforeAudit.walkSkipped?.directories ?? 0) + (beforeAudit.walkSkipped?.files ?? 0);
  const baselineIncomplete =
    beforeAudit.reaSimulation.parseStatus !== "complete" || baselineSkipped > 0;
  const baselineGap =
    baselineSkipped > 0
      ? `${baselineSkipped} entry(ies) outside the audit bounds`
      : `parse status ${beforeAudit.reaSimulation.parseStatus}`;

  const releaseExposurePartial = releaseExposure?.status === "partial";
  const releaseExposureLimitations = releaseExposure?.limitations.length ?? 0;
  const stages: OneClickDefenseStageSummary[] = [
    {
      stage: "1-release-exposure-scan",
      status:
        releaseExposureError === undefined && !releaseExposurePartial ? "passed" : "warn",
      headline:
        releaseExposureError !== undefined
          ? `Release exposure scan could not run (${releaseExposureError}); the shield pipeline continues without an exposure report`
          : releaseExposure
            ? `Inspected ${releaseExposure.filesInspected} file(s); ${releaseExposure.findings.length} raw source-map exposure finding(s) recorded${
                releaseExposurePartial
                  ? ` — partial scan: ${releaseExposureLimitations} limitation(s) left files uninspected or unparsed`
                  : ""
              } (this stage does not modify the target)`
            : "Binary/container target validated for direct shield injection",
    },
    {
      stage: "2-preflight-rea-audit",
      status: baselineIncomplete ? "warn" : "passed",
      headline: baselineIncomplete
        ? `Partial baseline REA exposure ${beforeAudit.exposureScore}/100 (${beforeAudit.protectionStatus}) audited across ${beforeAudit.exposedItems.length} surface items — ${baselineGap}`
        : `Baseline REA exposure ${beforeAudit.exposureScore}/100 (${beforeAudit.protectionStatus}) audited across ${beforeAudit.exposedItems.length} surface items`,
    },
    {
      stage: "3-exhaustion-and-deception-shield",
      // `protectionSkipped` means the shield refused to touch the artifact.
      // Every other consumer (CLI exit code, MCP isError, reporter) already acts
      // on it, so the stage summary must not keep claiming a passing injection.
      status: protection.protectionSkipped !== undefined ? "warn" : "passed",
      headline:
        protection.protectionSkipped !== undefined
          ? `Protection skipped: ${protection.protectionSkipped} — no shield was injected, so stage 4 verifies structure only`
          : `Injected ${deceptionSummary.decoyFunctionsInjected} tarpit/shadow procedures, ${deceptionSummary.fakeCrossReferencesCreated} SCC XRefs, and ${deceptionSummary.chaffAndEvidenceLuresEmbedded} Evidence Contract lures (preset: ${intensity})`,
    },
    {
      stage: "4-counter-rea-invariant-verification",
      status: verification.overallPassed ? "passed" : "warn",
      headline: `Defense score ${verification.defenseScore}/100 | Token amplification: ${verification.tokenAmplificationFactor}x | Attacker API bill: ~$${afterEst.estimatedCostUsd.toFixed(2)} | Runtime equivalence NOT VERIFIED`,
    },
  ];

  let manifestPath: string | undefined;
  let manifestSigned = false;
  if (options.emitManifest) {
    manifestPath = `${protection.outputPath}.bla-manifest.json`;
    const attestationKind =
      options.signManifest === true ? ("ed25519" as const) : ("unsigned" as const);
    const manifestPayload = {
      schema: "https://bla.tools/schemas/defense-manifest-v1.json",
      blaVersion: BLA_IDENTITY.version,
      protectedAt: new Date().toISOString(),
      // Honesty: this JSON is an attestation record, not a cryptographic signature.
      // Set attestationKind to "ed25519" only when a real signature is attached.
      attestationKind,
      inputSha256: protection.originalSha256,
      protectedSha256: protection.protectedSha256,
      detectedFormat: protection.detectedFormat,
      intensity,
      defenseScore: verification.defenseScore,
      // Stage 4's verdict belongs beside the score: a consumer that reads only
      // the manifest must not mistake a score from a failed verification for a
      // passing run (`overallSuccess` below is the same predicate).
      verificationPassed: verification.overallPassed,
      counteredReaVectors: protection.counteredReaVectors,
      reaBudgetsTargeted: REA_BUDGET_BREAKER_MATRIX.map((b) => b.id),
      exhaustionSummary,
      deceptionSummary,
    };
    let payloadToWrite: Record<string, unknown> = manifestPayload;
    if (attestationKind === "ed25519") {
      // manifestSigningKeyPem is guaranteed non-undefined by the fail-closed
      // validation at function entry whenever signManifest is true.
      payloadToWrite = signManifestPayload(manifestPayload, manifestSigningKeyPem!);
      manifestSigned = true;
    }
    writeFileAtomicSync(
      manifestPath,
      JSON.stringify(payloadToWrite, null, 2) + "\n",
      "utf8",
    );
    onOutput?.(manifestPath);
    stages.push({
      stage: "5-defense-attestation-manifest",
      status: verification.overallPassed ? "passed" : "warn",
      headline: `Emitted ${
        manifestSigned ? "ed25519-signed" : "unsigned"
      } Counter-REA attestation manifest${
        manifestSigned ? "" : " (not ed25519-signed)"
      } to ${manifestPath}${verification.overallPassed ? "" : " (structural verification failed)"}`,
    });
  }

  // The CLI exit code and the MCP `isError` flag key on `overallSuccess` alone.
  // Stage 4 proves structural checks only, so a shield that refused to touch the
  // artifact (`protectionSkipped`) must not leave that verdict true: every other
  // consumer of the field already acts on it, and `bla protect` treats the same
  // signal as a partial run (cli.ts).
  //
  // `protectionWarnings` deliberately stays out of this verdict. `harden.ts`
  // counts a member as hardened from the per-artifact defend report, and an
  // advisory warning (a dropped browser binding, a sibling glob that stopped at
  // its limit) is not a refusal to protect anything.
  const protectionPartial = protection.protectionSkipped !== undefined;

  return {
    blaVersion: BLA_IDENTITY.version,
    inputPath: absInput,
    outputPath: protection.outputPath,
    intensity,
    weaveDecoys: options.weaveDecoys === true,
    selfSeal: protection.selfSeal === true,
    browserSelfSeal: protection.browserSelfSealEnabled === true,
    ...(protection.browserSelfSealMode !== undefined
      ? { browserSelfSealMode: protection.browserSelfSealMode }
      : {}),
    ...(protection.browserSelfSealSkipped !== undefined
      ? { browserSelfSealSkipped: protection.browserSelfSealSkipped }
      : {}),
    sidecarEntangle: protection.sidecarEntangle === true,
    overallSuccess: verification.overallPassed && !protectionPartial,
    overallSuccessScope: "hardening-and-structural-checks",
    runtimeEquivalence: verification.runtimeEquivalence,
    stages,
    releaseExposure,
    beforeAudit,
    protection,
    verification,
    ...(manifestPath !== undefined ? { manifestPath } : {}),
    ...(manifestSigned ? { manifestSigned } : {}),
    exhaustionSummary,
    deceptionSummary,
  };
}
