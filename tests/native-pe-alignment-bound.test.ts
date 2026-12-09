import { describe, expect, it } from "vitest";
import { protectNativeBinary } from "../src/shields/formats/native.js";
import { buildPeFixture } from "./helpers/managed-pe.js";

/**
 * `SectionAlignment` / `FileAlignment` come from the image and size the new
 * section's `Buffer.alloc` + `alignUpU32`. A crafted file could declare a
 * gigabyte-scale power of two and make a ~1 KiB input allocate (and emit)
 * gigabytes; the shield must fall back to the plain image instead.
 */
const MAX_ALLOWED_GROWTH = 256 * 1024;

describe("native PE shield alignment bounds", () => {
  it("does not inflate an image that declares a gigabyte-scale FileAlignment", () => {
    const crafted = buildPeFixture({
      managed: false,
      sectionAlignment: 0x100000,
      fileAlignment: 0x100000,
      sizeOfHeaders: 0x200,
    });

    const out = protectNativeBinary(crafted, { intensity: "balanced" });

    expect(out.buffer.length).toBeLessThan(crafted.length + MAX_ALLOWED_GROWTH);
  });

  it("still injects the decoy section for a realistic alignment", () => {
    const normal = buildPeFixture({
      managed: false,
      sectionAlignment: 0x1000,
      fileAlignment: 0x200,
      sizeOfHeaders: 0x200,
    });

    const out = protectNativeBinary(normal, { intensity: "balanced" });

    expect(out.buffer.length).toBeGreaterThan(normal.length);
  });
});