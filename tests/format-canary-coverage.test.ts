import { describe, expect, it } from "vitest";
import { protectAndroidDexBuffer, protectIl2cppMetadataBuffer } from "../src/shields/formats/mobile-game.js";
import { protectApplePlistBuffer } from "../src/shields/formats/apple-plist.js";
import {
  protectDotnetManagedBuffer,
  REA_MAX_MANAGED_METADATA_REPRESENTATION_BYTES,
} from "../src/shields/formats/dotnet-managed.js";
import { protectJvmClassBuffer } from "../src/shields/formats/jvm-bytecode.js";
import { protectZipOrApkBuffer, readZipEntries, writeZipArchive } from "../src/shields/formats/archive.js";
import { buildPeFixture } from "./helpers/managed-pe.js";
import { containsCanaryCredentialBait } from "../src/shields/deception/bait-labels.js";

describe("Canary + system-diagnostic coverage on remaining formats", () => {
  it("embeds canary/diagnostic text in Android DEX string-pool trailer and keeps checksums valid", () => {
    const dex = Buffer.alloc(112, 0);
    dex.write("dex\n035\0", 0, "ascii");
    dex.writeUInt32LE(112, 32);
    dex.writeUInt32LE(112, 36);
    dex.writeUInt32LE(0x12345678, 40);
    const res = protectAndroidDexBuffer(dex, { intensity: "balanced", seed: "dex-canary" });
    expect(res.canaryTokensEmbedded).toBeGreaterThan(0);
    expect(res.diagnosticsEmbedded).toBeGreaterThan(0);
    expect(res.buffer.readUInt32LE(32)).toBe(res.buffer.length);
    expect(containsCanaryCredentialBait(res.buffer.toString("latin1"))).toBe(true);
    expect(res.buffer.toString("latin1")).toMatch(/\[.*ERROR|FAULT|DIAG|SYSTEM/i);
  });

  it("embeds canary/diagnostic literals in IL2CPP global-metadata.dat trailer", () => {
    const meta = Buffer.alloc(256, 0);
    meta.writeUInt32LE(0xfab11baf, 0);
    meta.writeInt32LE(29, 4);
    const res = protectIl2cppMetadataBuffer(meta, { intensity: "balanced", seed: "il2-canary" });
    expect(res.canaryTokensEmbedded).toBeGreaterThan(0);
    expect(res.diagnosticsEmbedded).toBeGreaterThan(0);
    expect(res.buffer.readUInt32LE(0)).toBe(0xfab11baf);
    expect(containsCanaryCredentialBait(res.buffer.toString("latin1"))).toBe(true);
  });

  it("embeds canaries and diagnostics as binary plist entries", () => {
    const bplist = Buffer.from("YnBsaXN0MDDQCAAAAAAAAAEBAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAJ", "base64");
    const res = protectApplePlistBuffer(bplist, { intensity: "balanced", seed: "bplist-canary" });
    expect(res.exceedsBinaryPlistNestingDepth).toBe(false);
    expect(res.canaryTokensEmbedded).toBeGreaterThan(0);
    expect(res.diagnosticsEmbedded).toBeGreaterThan(0);
    expect(res.buffer.subarray(0, 6).toString("latin1")).toBe("bplist");
    // Anti static de-blinding: seed-derived entitlement keys (no fixed `BLA*`
    // key names); recognized by the canary bait + diagnostic value shape.
    expect(containsCanaryCredentialBait(res.buffer.toString("latin1"))).toBe(true);
    expect(res.buffer.toString("latin1")).toMatch(/\[[^\]\n]{2,}\]\s*\([^)\n]{2,}\)/);
  });

  it(`embeds canary/diagnostic into .NET managed assemblies under ${REA_MAX_MANAGED_METADATA_REPRESENTATION_BYTES} cap`, () => {
    const pe = buildPeFixture({ managed: true });
    const res = protectDotnetManagedBuffer(pe, { intensity: "balanced", seed: "dotnet-canary" });
    expect(res.canaryTokensEmbedded).toBeGreaterThan(0);
    expect(res.diagnosticsEmbedded).toBeGreaterThan(0);
    expect(res.plan.totalReaRepresentationChargeBytes).toBeLessThan(
      REA_MAX_MANAGED_METADATA_REPRESENTATION_BYTES,
    );
    expect(containsCanaryCredentialBait(res.buffer.toString("latin1"))).toBe(true);
    expect(res.buffer.toString("latin1")).toContain(`maxRepresentationBytes:${REA_MAX_MANAGED_METADATA_REPRESENTATION_BYTES}`);
  });

  it("embeds canary/diagnostic text in a framed JVM constant pool", () => {
    const cls = Buffer.from("cafebabe000000370003010001410700010021000200000000000000000000", "hex");
    const res = protectJvmClassBuffer(cls, { intensity: "balanced", seed: "jvm-canary" });
    expect(res.mode).toBe("structural");
    expect(res.constantPoolEntriesAdded).toBeGreaterThan(0);
    expect(res.customAttributesAdded).toBe(1);
    expect(res.canaryTokensEmbedded).toBeGreaterThan(0);
    expect(res.diagnosticsEmbedded).toBeGreaterThan(0);
    expect(containsCanaryCredentialBait(res.buffer.toString("latin1"))).toBe(true);
  });

  it("embeds canary decoys into ZIP members and recursively hardens nested DEX", () => {
    const dex = Buffer.alloc(112, 0);
    dex.write("dex\n035\0", 0, "ascii");
    dex.writeUInt32LE(112, 32);
    dex.writeUInt32LE(112, 36);
    dex.writeUInt32LE(0x12345678, 40);
    const zip = writeZipArchive([
      { name: "readme.txt", data: Buffer.from("hello archive") },
      { name: "lib/classes.dex", data: dex },
    ]);
    const res = protectZipOrApkBuffer(zip, { intensity: "balanced", seed: "zip-canary" });
    expect(res.membersHardened).toBe(1);
    expect(res.canaryTokensEmbedded).toBeGreaterThan(0);
    expect(res.diagnosticsEmbedded).toBeGreaterThan(0);
    const entries = readZipEntries(res.buffer);
    expect(entries.find((e) => e.name === "readme.txt")?.data.toString()).toBe("hello archive");
    const outDex = entries.find((e) => e.name === "lib/classes.dex")!.data;
    // Anti static de-blinding: no fixed `BLA-DEX-SHIELD` banner; recognized by bait.
    expect(outDex.toString("latin1")).not.toContain("BLA-DEX-SHIELD");
    expect(containsCanaryCredentialBait(outDex.toString("latin1"))).toBe(true);
    expect(entries.some((e) => e.name.includes("bla-canary-tokens"))).toBe(true);
  });
});
