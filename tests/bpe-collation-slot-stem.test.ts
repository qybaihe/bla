import { describe, expect, it } from "vitest";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";
import { generateBpeTokenAmplifier } from "../src/shields/exhaustion/bpe-token-amplifier.js";
import { SeededPrng } from "../src/core/prng.js";

/**
 * The JS AST shield scrubs injected decoy *bindings* whose names carry a
 * greppable stem (`collationSlot`, `localeCollation`, ...). The BPE amplifier
 * also emitted the fixed `collationSlot_<tag>_...` stem as object *property
 * keys*, which the binding-scoped scrub never touched, so the stem survived
 * verbatim in every hardened artifact (and in its own `ref:` comments).
 */
describe("BPE amplifier object keys carry no greppable stem", () => {
  it("emits no collationSlot_ key in the generated fragment", () => {
    for (const intensity of ["balanced", "maximum", "bankrupt"] as const) {
      const bpe = generateBpeTokenAmplifier(new SeededPrng(`bpe-${intensity}`), intensity);
      expect(bpe.code, intensity).not.toMatch(/collationSlot_/);
    }
  });

  it("keeps the generated frozen object valid with the expected key count", () => {
    for (const intensity of ["balanced", "bankrupt"] as const) {
      const bpe = generateBpeTokenAmplifier(new SeededPrng(`bpe-valid-${intensity}`), intensity);
      const keys = [...bpe.code.matchAll(/^ {2}([A-Za-z_$][\w$]*): /gm)].map((m) => m[1]);
      expect(keys.length, intensity).toBe(bpe.amplifiedIdentifiersCount);
      expect(new Set(keys).size, intensity).toBe(keys.length);
    }
  });

  it("hardened output carries no collationSlot_ stem", () => {
    const out = transformJavaScriptWithBlaShield("export const k = 1;\n", {
      intensity: "bankrupt",
      filename: "b.mjs",
      seed: "z",
    });
    expect(out.code).not.toMatch(/collationSlot_/);
    expect(out.code).not.toMatch(/ref:collationSlot_/);
  });
});
