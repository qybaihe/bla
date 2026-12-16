import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import {
  assembleDeceptionRuntime,
  generateCounterReaDeceptionSuite,
} from "../src/shields/deception/index.js";

/**
 * The suite concatenates twelve generated fragments into the runtime that is
 * spliced into every hardened JS artifact. Nothing parsed the result, so a
 * generator that emitted invalid JS would ship a load-time SyntaxError into
 * every protected build and only a consumer's test run would notice.
 */
describe("deception runtime assembly", () => {
  it("refuses a fragment that is not valid JavaScript, naming it", () => {
    expect(() =>
      assembleDeceptionRuntime([
        { owner: "shadow-business-logic", code: "const ok = 1;" },
        { owner: "architecture-mirage", code: "const broken = ;" },
      ]),
    ).toThrow(/architecture-mirage[\s\S]*not valid JavaScript/);
  });

  it("ships a suite whose concatenation parses at every intensity", () => {
    for (const intensity of ["stealth", "balanced", "maximum", "bankrupt"] as const) {
      const suite = generateCounterReaDeceptionSuite(
        new SeededPrng(`assemble-${intensity}`),
        intensity,
      );
      expect(suite.combinedJsCode.length).toBeGreaterThan(0);
      expect(() =>
        assembleDeceptionRuntime([{ owner: "suite", code: suite.combinedJsCode }]),
      ).not.toThrow();
    }
  });
});
