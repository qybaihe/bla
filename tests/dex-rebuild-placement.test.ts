import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { generateAndroidDexXrefCounter } from "../src/shields/formats/android-dex-xref.js";
import {
  insertDexString,
  parseDexLayout,
  readDexStringPool,
  rebuildDex,
} from "../src/shields/formats/dex-layout.js";

describe("dex rebuild placement guards", () => {
  it("refuses duplicate appended strings that would overlap in the data section", () => {
    const original = generateAndroidDexXrefCounter(
      new SeededPrng("dex-rebuild-placement"),
      "stealth",
    ).dexBuffer;
    const inserted = insertDexString(original, "zs-dex-sidecar")!;
    expect(inserted).not.toBeNull();
    const layout = parseDexLayout(inserted)!;
    expect(layout).not.toBeNull();
    const pool = readDexStringPool(inserted)!;
    const maxString = pool[pool.length - 1]!;
    // Sorts strictly after every existing string, so only the duplicate pair
    // itself is invalid.
    const extra = `${maxString}~`;
    expect(() => rebuildDex(layout, { appendStrings: [extra, extra] })).toThrow(
      /duplicate|overlap/i,
    );
  });
});
