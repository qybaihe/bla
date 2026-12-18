import { describe, expect, it } from "vitest";
import { detectNativeEofAppendHazard } from "../src/shields/formats/native.js";
import { protectDotnetManagedBuffer } from "../src/shields/formats/dotnet-managed.js";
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
function withAuthenticodeCertificate(): Buffer {
  const buf = buildPeFixture({ managed: true });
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

  it("keeps a signed assembly byte-exact and names the skip", () => {
    const signed = withAuthenticodeCertificate();
    const result = protectDotnetManagedBuffer(signed, { seed: "signed-dotnet" });

    expect(result.skipReason).toMatch(/Authenticode/i);
    expect(result.decoyMembersEmitted).toBe(0);
    expect(result.buffer.equals(signed), "signed bytes were modified").toBe(true);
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
  it("defendTarget reports protectionSkipped and overallSuccess false", async () => {
    const { mkdtempSync, rmSync, writeFileSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const { defendTarget } = await import("../src/engine/defender.js");

    const dir = mkdtempSync(join(tmpdir(), "bla-dotnet-signed-"));
    try {
      const input = join(dir, "signed.dll");
      const output = join(dir, "signed.hardened.dll");
      writeFileSync(input, withAuthenticodeCertificate());

      const report = defendTarget({ inputPath: input, outputPath: output, intensity: "balanced", seed: "signed-defend" });
      expect(report.protection.protectionSkipped).toMatch(/Authenticode/i);
      expect(report.overallSuccess).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
