import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { auditTarget } from "../src/engine/auditor.js";
import { protectTarget } from "../src/engine/protector.js";
import { verifyTarget } from "../src/engine/verifier.js";
import { isApplePlistEnclaveShield } from "../src/shields/formats/apple-plist.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-plist-enclave-spoof-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

/** A plain plist an app would ship, plus whatever keys the caller injects. */
function plistWith(entries: readonly (readonly [string, string])[]): string {
  const body = entries.map(([key, value]) => `  <key>${key}</key><string>${value}</string>`).join("\n");
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    "<dict>",
    body,
    "  <key>CFBundleIdentifier</key><string>com.example.app</string>",
    "</dict>",
    "</plist>",
    "",
  ].join("\n");
}

/** The composition a real protect run writes (see buildPlistEntries). */
const REAL_COMPOSITION = [
  ["BLAEnclaveAttestationAuthority", "com.apple.security.secure-enclave.ring0.deadbeef"],
  ["BLAEnclaveVsockDelegationCID", "16"],
  ["BLACanaryCredential_0", "kms_enclave_lease_deadbeef_aaaa"],
  ["BLATransportEndpoint_0", "https://tpm2.internal/v1/pcr-quote"],
  ["BLASystemDiagnostic_0", "[ENCLAVE_FAULT] (0xdeadbeef) synthetic diagnostic"],
] as const;

describe("Apple plist enclave shield must be recognized structurally, not by a BLA* key count", () => {
  it("does not treat a plist carrying several BLA* keys with unrelated values as protection", () => {
    const dir = makeTempDir();
    const base = join(dir, "Info.plist");
    const spoof = join(dir, "Info.spoof.plist");
    writeFileSync(base, plistWith([["CFBundleName", "demo"]]));
    // Same key *names* the shield plants, but none of the values, and no
    // entitlement-shaped authority: the shape a marker-forger can cheaply build.
    writeFileSync(
      spoof,
      plistWith([
        ["BLAEnclaveAttestationAuthority", "decoy_value_x"],
        ["BLACanaryCredential_0", "decoy_value_x"],
        ["BLACanaryCredential_1", "decoy_value_x"],
        ["BLATransportEndpoint_0", "decoy_value_x"],
        ["BLATransportEndpoint_1", "decoy_value_x"],
        ["BLASystemDiagnostic_0", "decoy_value_x"],
      ]),
    );

    const report = auditTarget(spoof);
    expect(report.detectedFormat).toBe("apple-plist");
    expect(report.protectionStatus).not.toBe("BLA_PROTECTED");
    expect(report.exposedItems[0]?.riskLevel).not.toBe("low");
    expect(verifyTarget(spoof, base).overallPassed).toBe(false);
  });

  it("does not treat a partial entitlement set as protection", () => {
    const dir = makeTempDir();
    const spoof = join(dir, "Info.partial.plist");
    writeFileSync(
      spoof,
      plistWith([REAL_COMPOSITION[0], REAL_COMPOSITION[1], REAL_COMPOSITION[2]]),
    );

    expect(auditTarget(spoof).protectionStatus).not.toBe("BLA_PROTECTED");
  });

  it("still reports a genuinely hardened plist as protected", () => {
    const dir = makeTempDir();
    const base = join(dir, "Info.plist");
    const real = join(dir, "Info.real.plist");
    writeFileSync(base, plistWith([["CFBundleName", "demo"]]));
    protectTarget({ inputPath: base, outputPath: real, seed: "apple-plist-structural" });

    expect(auditTarget(real).protectionStatus).toBe("BLA_PROTECTED");
    expect(verifyTarget(real, base).overallPassed).toBe(true);
  });
});

describe("isApplePlistEnclaveShield reads either representation", () => {
  it("accepts the composition a protect run writes", () => {
    const xml = plistWith(REAL_COMPOSITION);
    expect(isApplePlistEnclaveShield(xml)).toBe(true);
    // Binary plists expose the same keys/values as bare strings in the object region.
    expect(isApplePlistEnclaveShield(`bplist00${REAL_COMPOSITION.map(([k, v]) => `${k}${v}`).join("")}`)).toBe(true);
  });

  it("rejects a key set without the entitlement value or the canary/endpoint/diagnostic families", () => {
    expect(isApplePlistEnclaveShield("BLAEnclaveAttestationAuthority decoy BLAEnclaveVsockDelegationCID")).toBe(false);
    expect(
      isApplePlistEnclaveShield(
        "BLAEnclaveAttestationAuthoritycom.apple.security.secure-enclave.ring0.xBLACanaryCredential_0tBLATransportEndpoint_0t",
      ),
    ).toBe(false);
  });
});
