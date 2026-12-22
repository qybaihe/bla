import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import {
  assembleExhaustionRuntime,
  generateCounterReaExhaustionSuite,
} from "../src/shields/exhaustion/index.js";

/**
 * The exhaustion suite concatenates six generated fragments into `combinedJsCode`,
 * which the JS AST shield splices into every hardened artifact. The deception
 * suite parses each fragment at assembly time so a generator regression fails
 * with the owner's name; the exhaustion suite joined its fragments unchecked.
 */
describe("exhaustion runtime assembly", () => {
  it("refuses a fragment that is not valid JavaScript, naming it", () => {
    expect(() =>
      assembleExhaustionRuntime([
        { owner: "obligation-flooder", code: "const ok = 1;" },
        { owner: "regex-worker-tarpit", code: "const broken = ;" },
      ]),
    ).toThrow(/regex-worker-tarpit[\s\S]*not valid JavaScript/);
  });

  it("ships a suite whose concatenation parses at every intensity", () => {
    for (const intensity of ["stealth", "balanced", "maximum", "bankrupt"] as const) {
      const suite = generateCounterReaExhaustionSuite(
        new SeededPrng(`exhaustion-assemble-${intensity}`),
        intensity,
      );
      expect(suite.combinedJsCode.length).toBeGreaterThan(0);
      expect(() =>
        assembleExhaustionRuntime([{ owner: "suite", code: suite.combinedJsCode }]),
      ).not.toThrow();
    }
  });
});
