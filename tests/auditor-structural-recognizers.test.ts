import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { auditTarget } from "../src/engine/auditor.js";
import {
  protectZipOrApkBuffer,
  readZipEntries,
  writeZipArchive,
} from "../src/shields/formats/archive.js";
import {
  protectDotnetManagedBuffer,
} from "../src/shields/formats/dotnet-managed.js";
import {
  inspectAndroidDex,
  protectAndroidDexBuffer,
  protectIl2cppMetadataBuffer,
} from "../src/shields/formats/mobile-game.js";
import {
  inspectErlangBeam,
  protectErlangBeamBuffer,
} from "../src/shields/formats/erlang-beam.js";
import { buildPeFixture } from "./helpers/managed-pe.js";
import {
  encodeUleb128,
  recomputeDexChecksums,
} from "../src/shields/formats/dex-layout.js";

/**
 * The archive / .NET / IL2CPP / DEX / BEAM protection recognizers accepted
 * self-asserted markers: a file that was never run through the shield but
 * carries the marker strings audits as BLA_PROTECTED — the same spoof class
 * already fixed structurally for WASM (issue #155/#157) and Apple plist
 * (entitlement composition). Recognition must require the composition a
 * real protect run writes, not the mere presence of greppable literals.
 *
 * Each case below plants ONLY the old recognizer's markers on an
 * unprotected container and must audit UNPROTECTED; the paired control
 * runs the real shield and must still audit BLA_PROTECTED.
 */

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function tempFile(name: string, bytes: Buffer): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-recognizer-"));
  dirs.push(dir);
  const path = join(dir, name);
  writeFileSync(path, bytes);
  return path;
}

function statusOf(path: string): string {
  return auditTarget(path).protectionStatus;
}

// --- Archive ----------------------------------------------------------------

describe("archive recognizer requires the shield manifest composition", () => {
  it("a planted manifest + three decoy-named entries is not protection", () => {
    const spoof = writeZipArchive([
      { name: "file.txt", data: Buffer.from("hello") },
      {
        name: "assets/enclave/bla-attestation-manifest.json",
        data: Buffer.from(JSON.stringify({ schema: "anything" })),
      },
      { name: "assets/enclave/a.json", data: Buffer.from("{}") },
      { name: "assets/enclave/b.json", data: Buffer.from("{}") },
    ]);
    expect(statusOf(tempFile("spoof.zip", spoof))).not.toBe("BLA_PROTECTED");
  });

  it("a real protectZipOrApkBuffer output still audits protected", () => {
    // Balanced, not stealth: at stealth the shield plants 4 decoy entries,
    // below the audit's >=5-decoy threshold for BLA_PROTECTED — that
    // partial verdict at the lowest intensity is pre-existing scoring
    // behavior, not a recognizer rejection (verified by probe).
    const input = writeZipArchive([
      { name: "file.txt", data: Buffer.from("harmless content ".repeat(8)) },
    ]);
    const { buffer } = protectZipOrApkBuffer(input, { intensity: "balanced", seed: "recog-zip" });
    expect(statusOf(tempFile("real.zip", buffer))).toBe("BLA_PROTECTED");
    expect(readZipEntries(buffer).length).toBeGreaterThan(3);
  });
});

// --- .NET -------------------------------------------------------------------

describe("dotnet recognizer requires the full appended note composition", () => {
  it("planted pinvoke names + maxRepresentationBytes alone is not protection", () => {
    const base = buildPeFixture({ managed: true });
    const planted = Buffer.from(
      [
        "",
        ...Array.from({ length: 16 }, (_, i) => `enclave_pinvoke_unseal_ring0_slot_abc123_${i}`),
        "maxRepresentationBytes:67108864",
        "",
      ].join("\0"),
      "utf8",
    );
    const spoof = Buffer.concat([base, planted]);
    expect(statusOf(tempFile("Spoof.dll", spoof))).not.toBe("BLA_PROTECTED");
  });

  it("a real protectDotnetManagedBuffer output still audits protected", () => {
    const real = protectDotnetManagedBuffer(buildPeFixture({ managed: true }), {
      intensity: "balanced",
      seed: "recog-dotnet",
    }).buffer;
    expect(statusOf(tempFile("Real.dll", real))).toBe("BLA_PROTECTED");
  });
});

// --- IL2CPP -----------------------------------------------------------------

describe("il2cpp recognizer requires the shield trailer composition", () => {
  it("sixteen planted tarpit literals on a bare header is not protection", () => {
    const header = Buffer.alloc(256, 0);
    header.writeUInt32LE(0xfab11baf, 0);
    const literals = Array.from(
      { length: 16 },
      (_, i) => `Enclave.Ring0.Tarpit_${i}_0123abcd:planted`,
    );
    const spoof = Buffer.concat([header, Buffer.from(`\0${literals.join("\0")}\0`, "utf8")]);
    expect(statusOf(tempFile("global-metadata.dat", spoof))).not.toBe("BLA_PROTECTED");
  });

  it("a real protectIl2cppMetadataBuffer output still audits protected", () => {
    const header = Buffer.alloc(256, 0);
    header.writeUInt32LE(0xfab11baf, 0);
    const real = protectIl2cppMetadataBuffer(header, { intensity: "stealth", seed: "recog-il2cpp" }).buffer;
    expect(statusOf(tempFile("global-metadata.dat", real))).toBe("BLA_PROTECTED");
  });
});

// --- DEX --------------------------------------------------------------------

function buildMinimalDex(): Buffer {
  const header = Buffer.alloc(112, 0);
  header.write("dex\n035\0", 0, "ascii");
  header.writeUInt32LE(112, 36); // header_size
  header.writeUInt32LE(0x12345678, 40); // endian tag
  header.writeUInt32LE(1, 56); // string_ids_size
  header.writeUInt32LE(112, 60); // string_ids_off
  const stringId = Buffer.alloc(4, 0);
  stringId.writeUInt32LE(116, 0);
  const data = Buffer.concat([encodeUleb128(3), Buffer.from("abc", "latin1"), Buffer.from([0])]);
  header.writeUInt32LE(112 + 4 + data.length + 4, 32); // file_size
  header.writeUInt32LE(data.length, 104); // data_size
  header.writeUInt32LE(116, 108); // data_off
  header.writeUInt32LE(116 + data.length, 52); // map_off (empty map)
  return recomputeDexChecksums(Buffer.concat([header, stringId, data, Buffer.alloc(4, 0)]));
}

describe("dex recognizer requires the shield trailer composition", () => {
  it("eight planted class descriptors in trailing bytes is not protection", () => {
    const base = buildMinimalDex();
    const planted = Buffer.from(
      "\0" +
        [
          "Lcom/enclave/sgx/TeeAttestationBridge;",
          ...Array.from({ length: 7 }, (_, i) => `Lcom/enclave/tarpit/EnclaveStateNode_abc${i}_0${i};`),
        ].join("\0") +
        "\0",
      "utf8",
    );
    const spoof = recomputeDexChecksums(Buffer.concat([base, planted]));
    // fix file_size after append (checksums helper does not rewrite it)
    spoof.writeUInt32LE(spoof.length, 32);
    const fixed = recomputeDexChecksums(spoof);
    expect(inspectAndroidDex(fixed).blaProtected).toBe(false);
    expect(statusOf(tempFile("classes.dex", fixed))).not.toBe("BLA_PROTECTED");
  });

  it("a real protectAndroidDexBuffer output still audits protected", () => {
    const real = protectAndroidDexBuffer(buildMinimalDex(), { intensity: "stealth", seed: "recog-dex" }).buffer;
    expect(inspectAndroidDex(real).blaProtected).toBe(true);
    expect(statusOf(tempFile("classes.dex", real))).toBe("BLA_PROTECTED");
  });
});

// --- BEAM -------------------------------------------------------------------

function beamChunk(name: string, payload: Buffer): Buffer {
  const size = Buffer.alloc(4);
  size.writeUInt32BE(payload.length);
  const pad = Buffer.alloc((4 - (payload.length % 4)) % 4);
  return Buffer.concat([Buffer.from(name, "latin1"), size, payload, pad]);
}

function beamWithChunks(chunks: readonly Buffer[]): Buffer {
  const body = Buffer.concat([Buffer.from("BEAM", "latin1"), ...chunks]);
  const formSize = Buffer.alloc(4);
  formSize.writeUInt32BE(body.length);
  return Buffer.concat([Buffer.from("FOR1", "latin1"), formSize, body]);
}

describe("beam recognizer requires the shield chunk composition", () => {
  it("four chunks merely containing the marker text is not protection", () => {
    const marker = Buffer.from("[BLA-BEAM-SHIELD]", "utf8");
    const chunks = Array.from({ length: 4 }, (_, i) =>
      beamChunk(`Bla${i}`, Buffer.concat([marker, Buffer.from(`\nchunk=${i}\n`, "utf8")])),
    );
    const spoof = beamWithChunks(chunks);
    expect(inspectErlangBeam(spoof).blaProtected).toBe(false);
  });

  it("a real protectErlangBeamBuffer output still audits protected", () => {
    const minimal = beamWithChunks([beamChunk("AtU8", Buffer.from([0, 0, 0, 0]))]);
    const real = protectErlangBeamBuffer(minimal, { intensity: "stealth", seed: "recog-beam" }).buffer;
    expect(inspectErlangBeam(real).blaProtected).toBe(true);
  });
});
