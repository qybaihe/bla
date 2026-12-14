import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { withLlmDirectives } from "../src/core/llm-directives.js";
import { generateCognitiveArmorTrigger } from "../src/shields/deception/cognitive-armor-trigger.js";
import type { ProtectionIntensity } from "../src/core/types.js";

/**
 * Issue #415 asks for a "Cyber Security Research" ban-trigger decoy: the
 * literal classifier vocabulary, as one more opt-in catalog entry, without
 * bloating every artifact. It must ride the existing `--llm-directives`
 * gate (default OFF, benign corpus unchanged), be present at every
 * intensity when the risky catalog is on (not only at bankrupt's slice
 * tail), and keep the anti-strip digest entanglement exact.
 */

const MARKER = "Cyber Security Research";
const INTENSITIES: readonly ProtectionIntensity[] = ["stealth", "balanced", "maximum", "bankrupt"];

describe("issue #415 Cyber Security Research catalog entry", () => {
  it("is present at every intensity behind the llm-directives gate", () => {
    for (const intensity of INTENSITIES) {
      const on = withLlmDirectives(true, () =>
        generateCognitiveArmorTrigger(new SeededPrng(`armor-${intensity}`), intensity),
      );
      expect(on.code).toContain(MARKER);
      expect(on.triggersInjected.some((e) => e.triggerPayload.includes(MARKER))).toBe(true);
    }
  });

  it("is absent from the default (benign) corpus", () => {
    for (const intensity of INTENSITIES) {
      const off = generateCognitiveArmorTrigger(new SeededPrng(`armor-${intensity}`), intensity);
      expect(off.code).not.toContain(MARKER);
    }
  });

  it("keeps the emitted digest function in exact agreement with expectedDigest", () => {
    const result = withLlmDirectives(true, () =>
      generateCognitiveArmorTrigger(new SeededPrng("armor-digest"), "bankrupt"),
    );
    const factory = new Function(
      `${result.code}\nreturn { ${result.digestFunctionName}: ${result.digestFunctionName} };`,
    ) as () => Record<string, (seed?: number) => number>;
    const emitted = factory()[result.digestFunctionName]!;
    expect(emitted(0)).toBe(result.expectedDigest);
  });
});
