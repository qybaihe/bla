import { describe, expect, it } from "vitest";
import {
  inspectErlangBeam,
  protectErlangBeamBuffer,
} from "../src/shields/formats/erlang-beam.js";
import {
  inspectUf2Firmware,
  isUf2Container,
  protectUf2FirmwareBuffer,
  UF2_BLOCK_BYTES,
} from "../src/shields/formats/firmware-uf2.js";

/**
 * SECURITY.md item 2 scopes a parser defect reachable from an artifact we are
 * asked to harden: out-of-bounds reads, unhandled malformed input, a crash, or
 * unbounded resource use. `erlang-beam` and `firmware-uf2` were the two
 * untested parsers; these pin their fail-closed contracts against truncated and
 * malformed input, matching the dex/pcap/sqlite suites.
 */

// --- Erlang BEAM ------------------------------------------------------------

function u32(value: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(value >>> 0);
  return b;
}

/** A minimal but complete `FOR1`/`BEAM` container holding one empty `AtU8` chunk. */
function beamWithOneChunk(): Buffer {
  const formSize = 4 + 8; // "BEAM" + chunk header (name + size), empty payload
  const buf = Buffer.alloc(8 + formSize);
  buf.write("FOR1", 0, "latin1");
  buf.writeUInt32BE(formSize, 4);
  buf.write("BEAM", 8, "latin1");
  buf.write("AtU8", 12, "latin1");
  buf.writeUInt32BE(0, 16);
  return buf;
}

describe("Erlang BEAM parser fail-closed contracts", () => {
  it("rejects a buffer without the FOR1/BEAM container", () => {
    expect(inspectErlangBeam(Buffer.from("not-a-beam-module-at-all")).validMagic).toBe(false);
    expect(() => protectErlangBeamBuffer(Buffer.from("nope"))).toThrow(/BEAM/i);
  });

  it("rejects a container whose declared form size does not match the buffer", () => {
    const truncated = beamWithOneChunk().subarray(0, 18);
    expect(() => protectErlangBeamBuffer(truncated)).toThrow(/BEAM/i);
  });

  it("rejects a chunk whose declared size runs past the form", () => {
    const buf = beamWithOneChunk();
    buf.writeUInt32BE(0xffff_ffff, 16); // chunk size far past the buffer
    expect(() => protectErlangBeamBuffer(buf)).toThrow(/BEAM/i);
  });

  it("reports a complete container as validly framed", () => {
    const inspection = inspectErlangBeam(beamWithOneChunk());
    expect(inspection.validMagic).toBe(true);
    expect(inspection.chunkNames).toContain("AtU8");
  });

  it("still reports a protected large module after the chunk budget is already met", () => {
    // A valid module with 70 chunks already sits at the balanced target of 72:
    // the shield has to plant its minimum decoy chunks so protect -> inspect
    // round-trips as protected instead of reporting false.
    const chunks: Buffer[] = [];
    const atomBody = Buffer.alloc(4 + 1 + 3);
    atomBody.writeInt32BE(1, 0);
    atomBody.writeUInt8(3, 4);
    atomBody.write("mod", 5, "ascii");
    const at = Buffer.concat([Buffer.from("AtU8", "latin1"), u32(atomBody.length), atomBody]);
    chunks.push(at);
    for (let i = 1; i < 70; i++) {
      const payload = Buffer.alloc(4, 0x41);
      chunks.push(Buffer.concat([Buffer.from("Code", "latin1"), u32(payload.length), payload]));
    }
    const form = Buffer.concat([Buffer.from("BEAM", "latin1"), ...chunks]);
    const large = Buffer.concat([Buffer.from("FOR1", "latin1"), u32(form.length), form]);

    const protectedBuf = protectErlangBeamBuffer(large, {
      intensity: "balanced",
      seed: "beam-large",
    });
    const inspected = inspectErlangBeam(protectedBuf.buffer);
    expect(protectedBuf.chunksInjected).toBeGreaterThanOrEqual(4);
    expect(inspected.blaProtected).toBe(true);
  });
});

// --- UF2 firmware -----------------------------------------------------------

/** Standard UF2 magic values (Microsoft UF2 spec). */
const UF2_MAGIC_START0 = 0x0a32_4655;
const UF2_MAGIC_START1 = 0x9e5d_5157;
const UF2_MAGIC_END = 0x0ab1_6f30;

/** One complete, magic-valid UF2 block. */
function uf2Block(): Buffer {
  const block = Buffer.alloc(UF2_BLOCK_BYTES);
  block.writeUInt32LE(UF2_MAGIC_START0, 0);
  block.writeUInt32LE(UF2_MAGIC_START1, 4);
  block.writeUInt32LE(0, 8); // flags
  block.writeUInt32LE(0x1000_0000, 12); // target address
  block.writeUInt32LE(256, 16); // payload size
  block.writeUInt32LE(0, 20); // block number
  block.writeUInt32LE(1, 24); // num blocks
  block.writeUInt32LE(0xe48b_ff56, 28); // device family
  block.writeUInt32LE(UF2_MAGIC_END, UF2_BLOCK_BYTES - 4);
  return block;
}

describe("UF2 firmware parser fail-closed contracts", () => {
  it("does not treat a short or garbage buffer as UF2", () => {
    expect(isUf2Container(Buffer.from("short"))).toBe(false);
    expect(isUf2Container(Buffer.alloc(UF2_BLOCK_BYTES))).toBe(false);
    expect(inspectUf2Firmware(Buffer.alloc(UF2_BLOCK_BYTES)).validMagic).toBe(false);
  });

  it("refuses a container that is not a whole number of blocks", () => {
    expect(() => protectUf2FirmwareBuffer(uf2Block().subarray(0, UF2_BLOCK_BYTES - 8))).toThrow(
      /UF2/i,
    );
  });

  it("refuses a container with a valid first block but a malformed second block", () => {
    const twoBlocks = Buffer.concat([uf2Block(), Buffer.alloc(UF2_BLOCK_BYTES)]);
    expect(() => protectUf2FirmwareBuffer(twoBlocks)).toThrow(/UF2/i);
  });

  it("still protects a single valid block while preserving its bytes", () => {
    const original = uf2Block();
    const result = protectUf2FirmwareBuffer(original, { intensity: "balanced", seed: "uf2-contract" });
    expect(result.originalBlocksPreserved).toBe(1);
    expect(result.blocksInjected).toBeGreaterThan(0);
    // The report has to count the decoy families the shield really emitted.
    expect(result.decoyFamilies).toBeGreaterThan(0);
    expect(result.buffer.subarray(0, UF2_BLOCK_BYTES).equals(original)).toBe(true);
    expect(inspectUf2Firmware(result.buffer).validMagic).toBe(true);
  });
});
