import { SeededPrng } from "../../core/prng.js";
import { hasManagedClrMetadata } from "../../core/detector.js";
import type { ProtectionIntensity } from "../../core/types.js";
import { buildCanaryAndDiagnosticPayloads } from "../deception/format-payloads.js";
import { detectNativeEofAppendHazard } from "./native.js";

/** Thrown when the buffer is not a managed CLR assembly and hardening it would corrupt it. */
export class UnsupportedDotnetManagedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UnsupportedDotnetManagedError";
  }
}

/**
 * Exact constant from `morluto/rea/src/dotnet/ManagedDecodeBudget.ts:9`.
 */
export const REA_MAX_MANAGED_METADATA_REPRESENTATION_BYTES = 64 * 1024 * 1024;

export interface DotnetManagedExhaustionPlan {
  readonly decoyNamespaceCount: number;
  readonly decoyPInvokeImports: readonly string[];
  readonly estimatedReaStringChargeBytes: number;
  readonly estimatedReaRowChargeBytes: number;
  readonly totalReaRepresentationChargeBytes: number;
}

/**
 * Plans the decoy P/Invoke names appended to the assembly as a NUL-delimited
 * text overlay. The overlay is not a CLR metadata table: no rows, strings or
 * namespaces are added to the PE's CLI metadata, so it does not charge REA's
 * `ManagedDecodeBudget` (`reserveRow` / `reserveString`). The charge counters
 * stay in the report shape for compatibility and are all zero; the measured
 * `appendedMetadataBytes` on the protection result reports what was appended.
 */
export function planDotnetManagedBudgetExhaustion(
  prng: SeededPrng,
  intensity: ProtectionIntensity = "balanced",
): DotnetManagedExhaustionPlan {
  void intensity;
  const tag = prng.hex(3);
  const decoyPInvokeImports: string[] = [];
  for (let i = 0; i < 16; i++) {
    const sym = `enclave_pinvoke_unseal_ring0_slot_${tag}_${i}`;
    decoyPInvokeImports.push(sym);
  }
  return {
    decoyNamespaceCount: 0,
    decoyPInvokeImports,
    estimatedReaStringChargeBytes: 0,
    estimatedReaRowChargeBytes: 0,
    totalReaRepresentationChargeBytes: 0,
  };
}

export function protectDotnetManagedBuffer(
  rawBuffer: Buffer,
  options: {
    readonly intensity?: ProtectionIntensity;
    readonly seed?: string | number;
  } = {},
): {
  readonly buffer: Buffer;
  readonly plan: DotnetManagedExhaustionPlan;
  readonly canaryTokensEmbedded: number;
  readonly diagnosticsEmbedded: number;
  /** Decoy members the appended metadata note actually carries. */
  readonly decoyMembersEmitted: number;
  /** Measured bytes appended as the NUL-delimited text overlay (not CLR metadata). */
  readonly appendedMetadataBytes: number;
  /** Always true: this shield only appends a text overlay and adds no CLR metadata rows. */
  readonly overlayOnly: true;
  /**
   * Set when the shield kept the file byte-exact instead of hardening it.
   * Present for an Authenticode-signed assembly, whose signature an append
   * would invalidate; the caller reports a skipped protection, not a success.
   */
  readonly skipReason?: string;
} {
  // Admission gate: the shield only makes sense for a managed assembly. The
  // detector routes on the same predicate, but `protectDotnetManagedBuffer` is
  // exported, and appending a metadata section to anything else corrupts the
  // file while the caller is told it was hardened.
  if (!hasManagedClrMetadata(rawBuffer)) {
    throw new UnsupportedDotnetManagedError(
      "Refusing to harden a buffer that is not a managed CLR assembly: expected a PE image with a CLR runtime header (data directory 14) and a `BSJB` metadata root.",
    );
  }
  // Appending past EOF invalidates Authenticode (the digest covers everything
  // except the certificate table). Check before allocating anything: a signed
  // assembly returns a byte-exact copy plus a skip reason so the caller reports
  // "not protected" instead of shipping a signature-invalid "hardened" file.
  if (detectNativeEofAppendHazard(rawBuffer) === "pe-authenticode-signature") {
    return {
      buffer: rawBuffer,
      plan: {
        decoyNamespaceCount: 0,
        decoyPInvokeImports: [],
        estimatedReaStringChargeBytes: 0,
        estimatedReaRowChargeBytes: 0,
        totalReaRepresentationChargeBytes: 0,
      },
      canaryTokensEmbedded: 0,
      diagnosticsEmbedded: 0,
      decoyMembersEmitted: 0,
      appendedMetadataBytes: 0,
      overlayOnly: true,
      skipReason:
        "the assembly carries an Authenticode signature, and appending decoy metadata would invalidate it; re-sign the hardened output or strip the signature before hardening",
    };
  }
  const intensity = options.intensity ?? "balanced";
  const prng = new SeededPrng(options.seed ?? "bla-dotnet-v1");
  const plan = planDotnetManagedBudgetExhaustion(prng, intensity);
  const deception = buildCanaryAndDiagnosticPayloads(prng, intensity);
  // Appended text overlay with canary bait and decoy P/Invoke names. It is
  // outside the PE sections, so no CLR metadata rows/strings are emitted and
  // no ManagedDecodeBudget charge is claimed.
  const metadataSection = Buffer.from(
    [
      "",
      ...plan.decoyPInvokeImports,
      `charge:${plan.totalReaRepresentationChargeBytes}`,
      `maxRepresentationBytes:${REA_MAX_MANAGED_METADATA_REPRESENTATION_BYTES}`,
      ...deception.textRecords,
      "",
    ].join("\0"),
    "utf8",
  );
  return {
    buffer: Buffer.concat([rawBuffer, metadataSection]),
    plan,
    canaryTokensEmbedded: deception.canary.syntheticCanaryTokens.length,
    diagnosticsEmbedded: deception.diagnostics.diagnosticsInjected.length,
    decoyMembersEmitted: plan.decoyPInvokeImports.length + deception.textRecords.length,
    appendedMetadataBytes: metadataSection.length,
    overlayOnly: true,
  };
}
