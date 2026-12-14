import { describe, expect, it } from "vitest";
import {
  inspectAndroidDex,
  protectAndroidDexBuffer,
  protectIl2cppMetadataBuffer,
} from "../src/shields/formats/mobile-game.js";
import {
  encodeUleb128,
  parseDexLayout,
  recomputeDexChecksums,
} from "../src/shields/formats/dex-layout.js";

/**
 * Two fail-open admissions in the mobile shields:
 *
 * DEX: `protectAndroidDexBuffer` appended its decoy trailer and rewrote
 * only `file_size`, leaving `data_size`/`data_off` describing the
 * pre-append data region — every declared section stopped short of EOF
 * while the inspector still reported the file protected. The trailer
 * region must be inside the declared data region.
 *
 * IL2CPP: admission was magic + >=256 bytes only, so a header whose
 * declared sections run past EOF (or a truncated real metadata) was
 * "protected" into a longer corrupt file instead of refused. Section
 * offset/size pairs in the header must stay within the input.
 */

function buildMinimalDex(): Buffer {
  const header = Buffer.alloc(112, 0);
  header.write("dex\n035\0", 0, "ascii");
  header.writeUInt32LE(112, 36);
  header.writeUInt32LE(0x12345678, 40);
  header.writeUInt32LE(1, 56); // string_ids_size
  header.writeUInt32LE(112, 60); // string_ids_off
  const stringId = Buffer.alloc(4, 0);
  stringId.writeUInt32LE(116, 0);
  const data = Buffer.concat([encodeUleb128(3), Buffer.from("abc", "latin1"), Buffer.from([0])]);
  header.writeUInt32LE(112 + 4 + data.length + 4, 32); // file_size
  header.writeUInt32LE(data.length, 104); // data_size
  header.writeUInt32LE(116, 108); // data_off
  header.writeUInt32LE(116 + data.length, 52); // map_off (count 0)
  return recomputeDexChecksums(Buffer.concat([header, stringId, data, Buffer.alloc(4, 0)]));
}

function il2cppHeader(): Buffer {
  const buf = Buffer.alloc(256, 0);
  buf.writeUInt32LE(0xfab11baf, 0);
  return buf;
}

describe("DEX trailer round-trips outside the declared data region", () => {
  it("declared region is preserved verbatim and the trailer parses back", () => {
    const input = buildMinimalDex();
    const before = {
      dataOff: input.readUInt32LE(108),
      dataSize: input.readUInt32LE(104),
      fileSize: input.readUInt32LE(32),
    };
    expect(before.dataOff + before.dataSize).toBeLessThanOrEqual(before.fileSize);

    const { buffer } = protectAndroidDexBuffer(input, { intensity: "stealth", seed: "dex-admission" });

    // The trailer is DELIBERATELY outside the declared data region:
    // parseDexLayout defines it as the bytes past data_off+data_size and
    // rebuildDex re-appends it after the structured end. Extending
    // data_size to EOF (an earlier draft of this fix) swallowed the
    // trailer into the structured pool and broke that round-trip.
    expect(buffer.readUInt32LE(108)).toBe(before.dataOff);
    expect(buffer.readUInt32LE(104)).toBe(before.dataSize);
    expect(buffer.readUInt32LE(32)).toBe(buffer.length);
    expect(inspectAndroidDex(buffer).blaProtected).toBe(true);
    const layout = parseDexLayout(buffer);
    expect(layout).not.toBeNull();
    expect(layout!.trailer.length).toBeGreaterThan(0);
  });

  it("refuses a DEX whose declared data region overruns file_size", () => {
    const header = Buffer.alloc(112, 0);
    header.write("dex\n035\0", 0, "ascii");
    header.writeUInt32LE(112, 36);
    header.writeUInt32LE(0x12345678, 40);
    header.writeUInt32LE(112, 32); // file_size == input length
    header.writeUInt32LE(0x7fffff00, 104); // data_size far past EOF
    header.writeUInt32LE(112, 108); // data_off
    expect(() => protectAndroidDexBuffer(header, { intensity: "stealth", seed: "dex-admission" }))
      .toThrow(/DEX container/);
  });
});

describe("IL2CPP admission refuses section tables that overrun the file", () => {
  it("refuses a header section offset past EOF", () => {
    const meta = il2cppHeader();
    // stringLiteral section (offset@12, size@16 in the v29 header layout):
    // offset far beyond the 256-byte input.
    meta.writeUInt32LE(0x7fffff00, 12);
    meta.writeUInt32LE(64, 16);
    expect(() => protectIl2cppMetadataBuffer(meta, { intensity: "balanced", seed: "il2-adm" }))
      .toThrow(/IL2CPP metadata/);
  });

  it("refuses a section whose offset+size overruns EOF", () => {
    const meta = il2cppHeader();
    // A later pair than case 1 (pairs start at @8 and step by 8): in-range
    // offset, size running past the 256-byte file.
    meta.writeUInt32LE(200, 24);
    meta.writeUInt32LE(4096, 28);
    expect(() => protectIl2cppMetadataBuffer(meta, { intensity: "balanced", seed: "il2-adm" }))
      .toThrow(/IL2CPP metadata/);
  });

  it("still accepts the historical zeroed 256-byte header fixture", () => {
    const meta = il2cppHeader();
    const out = protectIl2cppMetadataBuffer(meta, { intensity: "balanced", seed: "il2-adm" });
    expect(out.buffer.readUInt32LE(0)).toBe(0xfab11baf);
    expect(out.buffer.length).toBeGreaterThan(meta.length);
  });
});
