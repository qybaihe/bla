import { describe, expect, it } from "vitest";
import { protectDotnetManagedBuffer } from "../src/shields/formats/dotnet-managed.js";
import { buildPeFixture } from "./helpers/managed-pe.js";

function withAuthenticodeCertificate(managed = true): Buffer {
  const buf = buildPeFixture({ managed });
  const opt = 0x98;
  const certDir = opt + 96 + 4 * 8;
  const certOffset = buf.length;
  buf.writeUInt32LE(certOffset, certDir);
  buf.writeUInt32LE(8, certDir + 4);
  return Buffer.concat([buf, Buffer.alloc(8, 0x5a)]);
}

describe(".NET managed shield report honesty", () => {
  it("marks the unsigned result as overlay-only", () => {
    const result = protectDotnetManagedBuffer(buildPeFixture({ managed: true }), {
      seed: "overlay-only",
    });
    expect(result.overlayOnly).toBe(true);
    expect(result.decoyMembersEmitted).toBeGreaterThan(0);
    expect(result.appendedMetadataBytes).toBeGreaterThan(0);
  });

  it("marks the Authenticode-skipped result as overlay-only with zero work", () => {
    const result = protectDotnetManagedBuffer(withAuthenticodeCertificate(), {
      seed: "overlay-only-signed",
    });
    expect(result.skipReason).toMatch(/Authenticode/i);
    expect(result.overlayOnly).toBe(true);
    expect(result.decoyMembersEmitted).toBe(0);
    expect(result.appendedMetadataBytes).toBe(0);
  });
});
