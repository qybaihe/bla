import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { buildKeystream } from "../src/engine/encrypt-strings.js";
import { deriveDecoderMix, entryPadByte } from "../src/engine/string-decoder-stub.js";

/**
 * `deriveEntryKeystream` promises that two table rows never share an identical
 * byte-0 XOR pad. The pad is `ks[(j + i*s1) % kLen] ^ ((ks[(i*s2) % kLen] +
 * i*a + j*b) & 0xff)`: both keystream lookups are periodic in the keystream
 * length, so the row index only stays distinct through `i * a` modulo 256. That
 * needs an odd `a` — an even one repeats every 64 rows and re-opens the
 * many-time-pad recovery the comment says it closed.
 */
describe("encrypt-strings per-entry pad", () => {
  it("derives an odd additive term", () => {
    for (let n = 0; n < 128; n += 1) {
      const mix = deriveDecoderMix(new SeededPrng(`pad-seed-${n}`));
      expect(mix.a % 2, `pad-seed-${n}`).toBe(1);
      expect(mix.a).toBeGreaterThanOrEqual(19);
      expect(mix.a).toBeLessThanOrEqual(251);
    }
  });

  it("does not repeat a byte-0 pad one keystream-length later", () => {
    const mix = deriveDecoderMix(new SeededPrng("pad-seed-0"));
    const keystream = buildKeystream(new SeededPrng("pad-seed-0-keystream"), 64);
    for (const distance of [64, 128, 192]) {
      for (let i = 0; i < 64; i += 1) {
        expect(entryPadByte(keystream, i, 0, mix), `i=${i} d=${distance}`).not.toBe(
          entryPadByte(keystream, i + distance, 0, mix),
        );
      }
    }
  });
});
