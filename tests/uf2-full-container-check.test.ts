import { describe, expect, it } from "vitest";
import { isUf2Container, UF2_BLOCK_BYTES } from "../src/shields/formats/firmware-uf2.js";

// SF-21 (UF2 part): a buffer whose first block is valid but a later block is
// corrupt is not a UF2 container. isUf2Container must check every block.
function block(): Buffer {
  const b = Buffer.alloc(UF2_BLOCK_BYTES, 0);
  b.writeUInt32LE(0x0a324655, 0);
  b.writeUInt32LE(0x9e5d5157, 4);
  b.writeUInt32LE(0x0ab16f30, UF2_BLOCK_BYTES - 4);
  return b;
}

describe("UF2 container check", () => {
  it("accepts a fully valid multi-block container", () => {
    expect(isUf2Container(Buffer.concat([block(), block()]))).toBe(true);
  });

  it("rejects a container with a corrupt later block", () => {
    const bad = block();
    bad.writeUInt32LE(0xdeadbeef, UF2_BLOCK_BYTES - 4);
    expect(isUf2Container(Buffer.concat([block(), bad]))).toBe(false);
  });

  it("rejects truncated input", () => {
    expect(isUf2Container(block().subarray(0, 100))).toBe(false);
    expect(isUf2Container(Buffer.alloc(0))).toBe(false);
  });
});
