import { describe, expect, it } from "vitest";
import { decodeMutf8 } from "../src/shields/formats/dex-layout.js";

/**
 * `decodeMutf8` materialised the whole string as one `String.fromCharCode(...)`
 * argument list. V8 caps the argument count, so a DEX string_data_item longer
 * than ~64k UTF-16 units — routine in an obfuscated app that packs a blob into
 * one constant — threw `RangeError`, `parseDexLayout` swallowed it into `null`,
 * and callers then reported a perfectly valid DEX as "not a structurally
 * rewritable DEX container". Decode in chunks instead.
 */

describe("decodeMutf8 handles every length the DEX format admits", () => {
  it("decodes a string far past the spread-argument limit", () => {
    const units = 200_000;
    const bytes = Buffer.alloc(units, 0x41); // 'A' is one MUTF-8 byte

    const text = decodeMutf8(bytes);

    expect(text.length).toBe(units);
    expect(text.startsWith("AAAA")).toBe(true);
    expect(text.endsWith("AAAA")).toBe(true);
  });

  it("still decodes multi-byte characters and stops at the NUL terminator", () => {
    const bytes = Buffer.from([0x41, 0xc3, 0xa9, 0xe2, 0x82, 0xac, 0x00, 0x42]);

    expect(decodeMutf8(bytes)).toBe("Aé€");
  });
});
