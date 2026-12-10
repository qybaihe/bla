import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { pickUnusedIdentifier } from "../src/shields/javascript/ast-shield.js";

const HINT = "runtimeSeed";

function natural(seed: string): string {
  return new SeededPrng(seed).identifier({ style: "camel", hint: HINT, entropy: 4 });
}

describe("injected seed identifiers avoid customer names", () => {
  it("keeps the natural draw when nothing collides", () => {
    const seed = "collision-free-program";
    expect(pickUnusedIdentifier(new SeededPrng(seed), HINT, () => false)).toBe(natural(seed));
  });

  it("redraws away from a name the source already declares", () => {
    const seed = "collision-taken-program";
    const takenName = natural(seed);
    const picked = pickUnusedIdentifier(new SeededPrng(seed), HINT, (name) => name === takenName);

    expect(picked).not.toBe(takenName);
    expect(picked).toMatch(/^runtimeSeed/);
  });
});