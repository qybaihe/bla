import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";

// SF-15: constructing without a seed must not silently reuse one fixed stream
// for every project. Two no-arg instances must diverge, and the legacy fixed
// default string must be refused explicitly.
describe("SeededPrng explicit seed", () => {
  it("two no-seed instances do not share one fixed stream", () => {
    const a = new SeededPrng();
    const b = new SeededPrng();
    expect(a.nextUint32()).not.toBe(b.nextUint32());
  });

  it("refuses the legacy fixed default seed string", () => {
    expect(() => new SeededPrng("bla-default-seed-v1")).toThrow(/explicit seed|seed.*required/i);
  });

  it("explicit seeds stay deterministic", () => {
    expect(new SeededPrng("fixed").nextUint32()).toBe(new SeededPrng("fixed").nextUint32());
  });
});
