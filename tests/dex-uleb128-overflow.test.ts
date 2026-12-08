import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { generateAndroidDexXrefCounter } from "../src/shields/formats/android-dex-xref.js";
import { parseDexLayout } from "../src/shields/formats/dex-layout.js";

/**
 * DEX uleb128 is at most five bytes. JavaScript shifts are taken mod 32, so a
 * sixth byte used to fold into the value at bit 3 instead of bit 35 and decode to
 * a count the file never declared. The decoder must fail closed instead — the
 * same rule `wasm.ts` already applies to a section size.
 */
function generatedDex(): Buffer {
  return generateAndroidDexXrefCounter(new SeededPrng("dex-uleb-1"), "stealth").dexBuffer;
}

/** The last class_data item, which has room after it, so a patch cannot straddle another item. */
function lastClassDataOffset(dex: Buffer): number {
  const layout = parseDexLayout(dex)!;
  const offsets = layout.classDefs.map((def) => def.classDataOff);
  const last = offsets[offsets.length - 1]!;
  expect(dex.length - last).toBeGreaterThan(16);
  return last;
}

describe("DEX uleb128 decoding", () => {
  it("parses the generated DEX", () => {
    expect(parseDexLayout(generatedDex())).not.toBeNull();
  });

  it("still accepts a non-canonical five-byte encoding of zero", () => {
    const dex = generatedDex();
    const patched = Buffer.from(dex);
    // static/instance/direct/virtual counts: 5-byte zero for the first, plain zeros after.
    Buffer.from([0x80, 0x80, 0x80, 0x80, 0x00, 0x00, 0x00, 0x00]).copy(patched, lastClassDataOffset(dex));
    expect(parseDexLayout(patched)).not.toBeNull();
  });

  it("rejects a six-byte uleb128 instead of decoding a wrapped count", () => {
    const dex = generatedDex();
    const patched = Buffer.from(dex);
    // Five continuation bytes then a terminator: previously decoded to 0 and the
    // class_data parsed as empty; it is not a legal u32 uleb128 at all.
    Buffer.from([0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00]).copy(
      patched,
      lastClassDataOffset(dex),
    );
    expect(parseDexLayout(patched)).toBeNull();
  });
});