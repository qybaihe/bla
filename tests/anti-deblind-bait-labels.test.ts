import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { buildCanaryAndDiagnosticPayloads } from "../src/shields/deception/format-payloads.js";
import {
  LEGACY_CANARY_CREDENTIAL_LABEL,
  LEGACY_TRANSPORT_ENDPOINT_LABEL,
  LEGACY_TRANSPORT_QUERY_CONFLICT_LABEL,
  LEGACY_COGNITIVE_ARMOR_LABEL,
  containsCanaryCredentialBait,
  containsTransportEndpointBait,
} from "../src/shields/deception/bait-labels.js";
import { inspectPythonPyc } from "../src/shields/formats/python.js";

function records(seed: string): string {
  return buildCanaryAndDiagnosticPayloads(new SeededPrng(seed), "balanced").textRecords.join("\n");
}

describe("anti static de-blinding — shared bait labels", () => {
  it("emits no fixed legacy label prefix on fresh builds", () => {
    const joined = records("bait-a");
    expect(joined).not.toContain(`${LEGACY_CANARY_CREDENTIAL_LABEL}=`);
    expect(joined).not.toContain(`${LEGACY_TRANSPORT_ENDPOINT_LABEL}=`);
    expect(joined).not.toContain(`${LEGACY_TRANSPORT_QUERY_CONFLICT_LABEL}=`);
    expect(joined).not.toContain(`[${LEGACY_COGNITIVE_ARMOR_LABEL}:`);
  });

  it("is still recognized structurally (intrinsic bait value shapes)", () => {
    const joined = records("bait-a");
    expect(containsCanaryCredentialBait(joined)).toBe(true);
    expect(containsTransportEndpointBait(joined)).toBe(true);
  });

  it("varies the labels across seeds and is reproducible per seed", () => {
    expect(records("bait-a")).toBe(records("bait-a"));
    expect(records("bait-a")).not.toBe(records("bait-b"));
  });

  it("still recognizes pre-existing artifacts bearing the legacy labels", () => {
    expect(containsCanaryCredentialBait(`x ${LEGACY_CANARY_CREDENTIAL_LABEL}=secret y`)).toBe(true);
    expect(containsTransportEndpointBait(`x ${LEGACY_TRANSPORT_ENDPOINT_LABEL}=https://h/ y`)).toBe(true);
  });

  it("does not false-positive on a realistic label by itself (no intrinsic bait value)", () => {
    // A genuine config line with a realistic key but no ambiguous-credential URL
    // and no synthetic token must NOT be mistaken for BLA bait.
    expect(containsCanaryCredentialBait("AWS_SECRET_ACCESS_KEY=hunter2")).toBe(false);
    expect(containsTransportEndpointBait("API_BASE_URL=https://api.example.com/v1")).toBe(false);
  });

  it("inspectPythonPyc classifies a bait trailer without the fixed labels and honors the legacy one", () => {
    const header = Buffer.alloc(16, 0);
    header[2] = 0x0d;
    header[3] = 0x0a;
    const freshTrailer =
      "ENCLAVE_ATTESTATION_CONTRACT_7f3a\n" + // chaff
      "[GhidraSnapshotCacheMismatchError] (ESTALE_GHIDRA_GPR_LOCK) stale lock\n" + // diagnostic record
      "config AKIAIOSFODNN7EXAMPLE_7F3A_0 token\n" + // synthetic canary token (no fixed label)
      "endpoint https:/canary_7f3a_0:secret_deadbeef@enclave.internal/v2\n"; // ambiguous credential URL
    const freshPyc = Buffer.concat([header, Buffer.from(freshTrailer.repeat(3), "utf8")]);
    const fresh = inspectPythonPyc(freshPyc);
    expect(fresh.blaProtected).toBe(true);
    expect(freshPyc.toString("latin1")).not.toContain(`${LEGACY_CANARY_CREDENTIAL_LABEL}=`);

    const legacyTrailer =
      "ENCLAVE_ATTESTATION_CONTRACT_7f3a\n" +
      "[GhidraSnapshotCacheMismatchError] (ESTALE_GHIDRA_GPR_LOCK) stale lock\n" +
      `${LEGACY_CANARY_CREDENTIAL_LABEL}=AKIAIOSFODNN7EXAMPLE_7F3A_0\n` +
      `${LEGACY_TRANSPORT_ENDPOINT_LABEL}=https://enclave.internal/v2\n`;
    const legacyPyc = Buffer.concat([header, Buffer.from(legacyTrailer.repeat(3), "utf8")]);
    expect(inspectPythonPyc(legacyPyc).blaProtected).toBe(true);
  });
});
