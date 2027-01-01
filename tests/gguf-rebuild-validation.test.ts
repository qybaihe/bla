import { describe, expect, it } from "vitest";
import {
  encodeGgufStringKv,
  parseGgufLayout,
  rebuildGguf,
} from "../src/shields/formats/gguf-layout.js";

function makeGguf(): Buffer {
  const u32 = (n: number): Buffer => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n >>> 0, 0);
    return b;
  };
  const u64 = (n: bigint | number): Buffer => {
    const b = Buffer.alloc(8);
    b.writeBigUInt64LE(BigInt(n), 0);
    return b;
  };
  const str = (text: string): Buffer => {
    const encoded = Buffer.from(text, "utf8");
    return Buffer.concat([u64(encoded.length), encoded]);
  };
  const headerAndInfos = Buffer.concat([
    Buffer.from("GGUF", "ascii"),
    u32(3),
    u64(0), // tensorCount
    u64(1), // kvCount
    str("k"),
    u32(4), // UINT32
    u32(7),
  ]);
  const padSize = (32 - (headerAndInfos.length % 32)) % 32;
  return Buffer.concat([headerAndInfos, Buffer.alloc(padSize), Buffer.alloc(64, 7)]);
}

describe("rebuildGguf validates the rebuilt container", () => {
  it("refuses to append a metadata key that already exists", () => {
    const gguf = makeGguf();
    const layout = parseGgufLayout(gguf);
    expect(layout).not.toBeNull();

    expect(() =>
      rebuildGguf(gguf, layout!, { appendKvs: [encodeGgufStringKv("k", "duplicate")] }),
    ).toThrow(/duplicate|layout validation|parse/i);
  });

  it("refuses a caller-supplied alignment above the parser ceiling", () => {
    const gguf = makeGguf();
    const layout = parseGgufLayout(gguf);
    expect(layout).not.toBeNull();

    expect(() =>
      rebuildGguf(gguf, { ...layout!, alignment: 1_048_584 }),
    ).toThrow(/alignment/i);
  });
});
