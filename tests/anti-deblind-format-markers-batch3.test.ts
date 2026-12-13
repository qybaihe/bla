import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { containsCanaryCredentialBait } from "../src/shields/deception/bait-labels.js";
import {
  inspectEvmBytecode,
  protectEvmBytecodeBuffer,
  buildSolidityMetadataTrailer,
} from "../src/shields/formats/evm-bytecode.js";
import {
  inspectModelBuffer,
  protectGgufBuffer,
  protectSafetensorsBuffer,
  buildSafetensorsBuffer,
} from "../src/shields/formats/model.js";
import { encodeGgufStringKv } from "../src/shields/formats/gguf-layout.js";
import {
  protectAppleXmlPlist,
  inspectApplePlistRegion,
} from "../src/shields/formats/apple-plist.js";
import {
  protectAndroidDexBuffer,
  inspectAndroidDex,
  protectIl2cppMetadataBuffer,
} from "../src/shields/formats/mobile-game.js";
import { inspectJvmClass, protectJvmClassBuffer } from "../src/shields/formats/jvm-bytecode.js";
import { protectDotnetManagedBuffer } from "../src/shields/formats/dotnet-managed.js";
import { buildPeFixture } from "./helpers/managed-pe.js";

/**
 * Batch 3 of the anti static de-blinding work: the remaining fixed, BLA-branded
 * format shield markers are now seed-derived, recognizers key on intrinsic
 * structure, and pre-existing artifacts bearing the legacy markers stay
 * recognized. A de-blinding (LASIK-class) stripper can no longer locate the
 * shield by a fixed `[BLA-*-SHIELD]` / `BLA*` literal.
 */
describe("anti static de-blinding — batch 3 format markers", () => {
  const EVM_FIXED = "[BLA-EVM-SHIELD]";

  it("EVM: no fixed shield value, recognized by intrinsic canary shape, per-seed varying", () => {
    const runtime = Buffer.from("6080604052348015600f575f80fd5b50", "hex");
    const a = protectEvmBytecodeBuffer(runtime, { intensity: "balanced", seed: "evm-a" });
    const b = protectEvmBytecodeBuffer(runtime, { intensity: "balanced", seed: "evm-b" });
    expect(a.buffer.toString("latin1")).not.toContain(EVM_FIXED);
    expect(inspectEvmBytecode(a.buffer).blaProtected).toBe(true);
    // Reproducible per seed, varying across seeds.
    expect(protectEvmBytecodeBuffer(runtime, { intensity: "balanced", seed: "evm-a" }).buffer.equals(a.buffer)).toBe(true);
    expect(a.buffer.equals(b.buffer)).toBe(false);
    // Original runtime prefix preserved (red line).
    expect(a.buffer.subarray(0, runtime.length).equals(runtime)).toBe(true);
  });

  it("EVM: a genuine Solidity trailer with no canary is NOT mistaken for a shield", () => {
    const runtime = Buffer.from("6080604052", "hex");
    const benign = Buffer.concat([
      runtime,
      buildSolidityMetadataTrailer([["ipfs", "QmSomeCidValueThatIsNotACanary"]]),
    ]);
    expect(inspectEvmBytecode(benign).blaProtected).toBe(false);
  });

  it("EVM: pre-existing artifacts bearing the legacy fixed fields stay recognized", () => {
    const runtime = Buffer.from("6080604052", "hex");
    const legacy = Buffer.concat([
      runtime,
      buildSolidityMetadataTrailer([
        ["solc", Buffer.from([0x00, 0x08, 0x1e])],
        ["bla", EVM_FIXED],
        ["bla_evm_canary", "0123456789abcdef"],
        ["pad", "x".repeat(96)],
      ]),
    ]);
    expect(inspectEvmBytecode(legacy).blaProtected).toBe(true);
  });

  function tensorlessGguf(): Buffer {
    const gguf = Buffer.alloc(24);
    gguf.write("GGUF", 0, "ascii");
    gguf.writeUInt32LE(3, 4);
    gguf.writeBigUInt64LE(0n, 8);
    gguf.writeBigUInt64LE(0n, 16);
    return gguf;
  }

  it("GGUF: no fixed [BLA-MODEL-SHIELD] banner, still recognized; legacy banner honored", () => {
    const res = protectGgufBuffer(tensorlessGguf(), { intensity: "balanced", seed: "gguf-a" });
    expect(res.buffer.toString("latin1")).not.toContain("[BLA-MODEL-SHIELD]");
    expect(inspectModelBuffer(res.buffer).blaProtected).toBe(true);

    // Pre-existing artifact carrying the legacy general.description marker stays
    // recognized (back-compat).
    const legacy = Buffer.concat([
      tensorlessGguf().subarray(0, 24),
      encodeGgufStringKv("general.description", "[BLA-MODEL-SHIELD] legacy"),
    ]);
    // Fix the kv_count to 1 so the legacy fixture parses as one metadata KV.
    legacy.writeBigUInt64LE(1n, 16);
    expect(inspectModelBuffer(legacy).blaProtected).toBe(true);
  });

  it("safetensors: no BLA-branded signature key/value, still recognized via enclave.* metadata", () => {
    const header = {
      w: { dtype: "F32", shape: [2], data_offsets: [0, 8] },
      __metadata__: { description: "weights" },
    };
    const src = buildSafetensorsBuffer(header, Buffer.alloc(8));
    const res = protectSafetensorsBuffer(src, { intensity: "balanced", seed: "st-a" });
    const text = res.buffer.toString("utf8");
    expect(text).not.toContain("bla.shield.signature");
    expect(text).not.toContain("BLA-MODEL-SHIELD");
    expect(inspectModelBuffer(res.buffer).blaProtected).toBe(true);
  });

  const XML_PLIST = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleName</key><string>MyApp</string>
</dict></plist>`;

  it("apple-plist: no fixed BLA* entitlement keys, recognized by value shapes, legacy honored", () => {
    const a = protectAppleXmlPlist(XML_PLIST, { seed: "plist-a" });
    const b = protectAppleXmlPlist(XML_PLIST, { seed: "plist-b" });
    expect(a.xmlPlist).not.toMatch(/<key>BLA[A-Za-z0-9_]+<\/key>/);
    expect(inspectApplePlistRegion(a.xmlPlist).blaProtected).toBe(true);
    expect(a.xmlPlist).not.toBe(b.xmlPlist);

    // Legacy artifact bearing the fixed BLA* keys with the real enclave
    // entitlement composition stays recognized (a bare BLA* key count is a
    // spoofable self-assertion, so the composition — the authority VALUE prefix
    // and the canary/transport/diagnostic entries — is required).
    const legacyRegion =
      "<key>BLAEnclaveAttestationAuthority</key><string>com.apple.security.secure-enclave.ring0.abcd</string>" +
      "<key>BLAEnclaveVsockDelegationCID</key><integer>16</integer>" +
      "<key>BLACanaryCredential_0</key><string>AKIAIOSFODNN7EXAMPLE</string>" +
      "<key>BLATransportEndpoint_0</key><string>https:/user:secret@host</string>" +
      "<key>BLASystemDiagnostic_0</key><string>[AuthError] (0x1) unseal failed</string>";
    expect(inspectApplePlistRegion(legacyRegion).blaProtected).toBe(true);
  });

  it("apple-plist: an ordinary plist with a realistic key is not a false positive", () => {
    const ordinary =
      "<key>com.apple.developer.networking.wifi-info</key><true/>" +
      "<key>CFBundleIdentifier</key><string>com.example.app</string>";
    expect(inspectApplePlistRegion(ordinary).blaProtected).toBe(false);
  });

  function freshDex(): Buffer {
    const dex = Buffer.alloc(112, 0);
    dex.write("dex\n035\0", 0, "ascii");
    dex.writeUInt32LE(112, 32);
    dex.writeUInt32LE(112, 36);
    dex.writeUInt32LE(0x12345678, 40);
    return dex;
  }

  it("DEX: no fixed [BLA-DEX-SHIELD-V1] banner, still recognized", () => {
    const a = protectAndroidDexBuffer(freshDex(), { intensity: "balanced", seed: "dex-a" });
    expect(a.buffer.toString("latin1")).not.toContain("[BLA-DEX-SHIELD-V1]");
    expect(inspectAndroidDex(a.buffer).blaProtected).toBe(true);
    expect(containsCanaryCredentialBait(a.buffer.toString("latin1"))).toBe(true);
    const b = protectAndroidDexBuffer(freshDex(), { intensity: "balanced", seed: "dex-b" });
    expect(a.buffer.equals(b.buffer)).toBe(false);
  });

  it("IL2CPP: no fixed [BLA-IL2CPP-SHIELD] banner in the trailer", () => {
    const meta = Buffer.alloc(256, 0);
    meta.writeUInt32LE(0xfab11baf, 0);
    meta.writeInt32LE(29, 4);
    const res = protectIl2cppMetadataBuffer(meta, { intensity: "balanced", seed: "il2-a" });
    expect(res.buffer.toString("latin1")).not.toContain("[BLA-IL2CPP-SHIELD]");
    // Intrinsic recognition signal: >=16 Enclave.Ring0.Tarpit_* metadata literals.
    expect((res.buffer.toString("latin1").match(/Enclave\.Ring0\.Tarpit_\d+_[0-9a-f]{8}:/g) ?? []).length)
      .toBeGreaterThanOrEqual(16);
  });

  it(".NET: no fixed BLA_DOTNET_CLR_SHIELD_V1 banner; >=8 decoy P/Invoke imports remain", () => {
    const pe = buildPeFixture({ managed: true });
    const res = protectDotnetManagedBuffer(pe, { intensity: "balanced", seed: "dn-a" });
    const text = res.buffer.toString("latin1");
    expect(text).not.toContain("BLA_DOTNET_CLR_SHIELD_V1");
    expect((text.match(/enclave_pinvoke_unseal_ring0_slot_[0-9a-f]+_\d+/g) ?? []).length)
      .toBeGreaterThanOrEqual(8);
  });

  function freshJvmClass(): Buffer {
    return Buffer.from(
      "cafebabe000000370003010001410700010021000200000000000000000000",
      "hex",
    );
  }

  it("JVM: no fixed BlaEnclaveDelegation / [BLA-JVM-ENCLAVE] literals, recognized by StateNode decoys", () => {
    const res = protectJvmClassBuffer(freshJvmClass(), { intensity: "balanced", seed: "jvm-a" });
    const text = res.buffer.toString("latin1");
    expect(text).not.toContain("BlaEnclaveDelegation");
    expect(text).not.toContain("[BLA-JVM-ENCLAVE");
    expect(inspectJvmClass(res.buffer).blaProtected).toBe(true);
    const b = protectJvmClassBuffer(freshJvmClass(), { intensity: "balanced", seed: "jvm-b" });
    expect(res.buffer.equals(b.buffer)).toBe(false);
  });
});
