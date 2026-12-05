import { describe, expect, it } from "vitest";
import { inspectWasmBinary } from "../src/shields/formats/wasm.js";

const HEADER = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
const CUSTOM = Buffer.from([0x00]);

function moduleWithSize(sizeLeb: readonly number[], payloadBytes = 8): Buffer {
  return Buffer.concat([HEADER, CUSTOM, Buffer.from(sizeLeb), Buffer.alloc(payloadBytes, 0x41)]);
}

describe("WASM unsigned LEB128 section size", () => {
  it("rejects a six-byte u32 size instead of folding it into a wrapped value", () => {
    // 0x80 ×5 then 0x01: six bytes. JavaScript shifts are taken mod 32, so the
    // old decoder folded the last byte into bit 3 and returned 8 — accepting an
    // oversized size as a well-formed section.
    const mod = moduleWithSize([0x80, 0x80, 0x80, 0x80, 0x80, 0x01]);

    const info = inspectWasmBinary(mod);

    expect(info.validMagic).toBe(true);
    expect(info.sectionCount).toBe(0);
  });

  it("still accepts a padded five-byte u32 encoding", () => {
    // 8 encoded in five bytes: legal padding per the binary-format rules.
    const mod = moduleWithSize([0x88, 0x80, 0x80, 0x80, 0x00]);

    expect(inspectWasmBinary(mod).sectionCount).toBe(1);
  });

  it("still accepts a one-byte size", () => {
    const mod = moduleWithSize([0x08]);

    expect(inspectWasmBinary(mod).sectionCount).toBe(1);
  });
});
