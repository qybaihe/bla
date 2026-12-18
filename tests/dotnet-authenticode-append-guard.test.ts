import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { defendTarget } from "../src/engine/defender.js";
import { protectTarget } from "../src/engine/protector.js";
import { detectNativeEofAppendHazard } from "../src/shields/formats/native.js";
import {
  protectDotnetManagedBuffer,
  UnsupportedDotnetManagedError,
} from "../src/shields/formats/dotnet-managed.js";
import { buildPeFixture } from "./helpers/managed-pe.js";

/**
 * Appending to a PE image invalidates Authenticode: the digest covers every
 * byte except the certificate table. The native shield already refuses that
 * append via `detectNativeEofAppendHazard`, but `.NET` images route to their
 * own shield, which appended unconditionally. A signed assembly a developer
 * built would come back "hardened" and signature-invalid.
 *
 * The shield cannot rewrite the certificate, so the honest outcome is a
 * byte-exact copy plus a `skipReason` — the caller then reports a skipped
 * protection (CLI exit 2, MCP isError, defender `overallSuccess: false`)
 * instead of shipping a file Windows now treats as tampered.
 */
function withAuthenticodeCertificate(managed = true): Buffer {
  const buf = buildPeFixture({ managed });
  const opt = 0x98;
  // Data Directory 4 = IMAGE_DIRECTORY_ENTRY_SECURITY (file offset + size).
  const certDir = opt + 96 + 4 * 8;
  const certOffset = buf.length;
  buf.writeUInt32LE(certOffset, certDir);
  buf.writeUInt32LE(8, certDir + 4);
  return Buffer.concat([buf, Buffer.alloc(8, 0x5a)]);
}

describe(".NET shield refuses to break an Authenticode signature", () => {
  it("classifies the fixture as a PE Authenticode hazard", () => {
    expect(detectNativeEofAppendHazard(withAuthenticodeCertificate())).toBe(
      "pe-authenticode-signature",
    );
  });

  it("keeps a signed assembly byte-exact, zeroes its plan, and names the skip", () => {
    const signed = withAuthenticodeCertificate();
    const result = protectDotnetManagedBuffer(signed, { seed: "signed-dotnet" });

    expect(result.skipReason).toMatch(/Authenticode/i);
    expect(result.decoyMembersEmitted).toBe(0);
    expect(result.canaryTokensEmbedded).toBe(0);
    expect(result.diagnosticsEmbedded).toBe(0);
    expect(result.plan).toEqual({
      decoyNamespaceCount: 0,
      decoyPInvokeImports: [],
      estimatedReaStringChargeBytes: 0,
      estimatedReaRowChargeBytes: 0,
      totalReaRepresentationChargeBytes: 0,
    });
    expect(result.buffer.equals(signed), "signed bytes were modified").toBe(true);
  });

  it("still throws UnsupportedDotnetManagedError for a signed native (non-CLR) PE", () => {
    const signedNative = withAuthenticodeCertificate(false);
    expect(detectNativeEofAppendHazard(signedNative)).toBe("pe-authenticode-signature");
    expect(() =>
      protectDotnetManagedBuffer(signedNative, { seed: "signed-native-dotnet" }),
    ).toThrow(UnsupportedDotnetManagedError);
  });

  it("still hardens an unsigned managed assembly", () => {
    const unsigned = buildPeFixture({ managed: true });
    const result = protectDotnetManagedBuffer(unsigned, { seed: "unsigned-dotnet" });

    expect(result.skipReason).toBeUndefined();
    expect(result.buffer.length).toBeGreaterThan(unsigned.length);
    expect(result.decoyMembersEmitted).toBeGreaterThan(0);
  });
});

describe("signed .NET propagates as a skipped protection, not a success", () => {
  it("protectTarget writes byte-exact output and reports zero counts and no countered vector", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-dotnet-signed-protect-"));
    try {
      const signed = withAuthenticodeCertificate();
      const input = join(dir, "signed.dll");
      const output = join(dir, "signed.hardened.dll");
      writeFileSync(input, signed);

      const result = protectTarget({
        inputPath: input,
        outputPath: output,
        intensity: "balanced",
        seed: "signed-protect",
      });

      expect(readFileSync(output).equals(signed)).toBe(true);
      expect(result.protectionSkipped).toMatch(/Authenticode/i);
      expect(result.metrics.decoyFunctionsInjected).toBe(0);
      expect(result.metrics.chaffPayloadsEmbedded).toBe(0);
      expect(result.metrics.binarySectionsPatched).toBe(0);
      expect(result.counteredReaVectors).not.toContain("dotnet-managed-budget");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("protectTarget still hardens an unsigned managed DLL", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-dotnet-unsigned-protect-"));
    try {
      const unsigned = buildPeFixture({ managed: true });
      const input = join(dir, "unsigned.dll");
      const output = join(dir, "unsigned.hardened.dll");
      writeFileSync(input, unsigned);

      const result = protectTarget({
        inputPath: input,
        outputPath: output,
        intensity: "balanced",
        seed: "unsigned-protect",
      });

      expect(readFileSync(output).length).toBeGreaterThan(unsigned.length);
      expect(result.protectionSkipped).toBeUndefined();
      expect(result.metrics.decoyFunctionsInjected).toBeGreaterThan(0);
      expect(result.metrics.chaffPayloadsEmbedded).toBeGreaterThan(0);
      expect(result.metrics.binarySectionsPatched).toBe(0);
      expect(result.counteredReaVectors).toContain("dotnet-managed-budget");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("defendTarget reports protectionSkipped and overallSuccess false", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-dotnet-signed-"));
    try {
      const input = join(dir, "signed.dll");
      const output = join(dir, "signed.hardened.dll");
      writeFileSync(input, withAuthenticodeCertificate());

      const report = defendTarget({
        inputPath: input,
        outputPath: output,
        intensity: "balanced",
        seed: "signed-defend",
      });
      expect(report.protection.protectionSkipped).toMatch(/Authenticode/i);
      expect(report.overallSuccess).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
