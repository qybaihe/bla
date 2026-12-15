import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { generateCognitiveArmorTrigger } from "../src/shields/deception/cognitive-armor-trigger.js";
import { generateCanaryHoneypot } from "../src/shields/deception/canary-honeypot.js";

// SF-16: the cognitive-armor GUID must vary per build (no cross-artifact tell)
// and canary tokens must not match the AWS access-key-id shape that secret
// scanners block on.
const AWS_KEY_RE = /^AKIA[0-9A-Z]{16}$/;

describe("canary GUID and token shape", () => {
  it("GUID varies by seed and is embedded consistently", () => {
    const a = generateCognitiveArmorTrigger(new SeededPrng("guid-seed-a"), "balanced");
    const b = generateCognitiveArmorTrigger(new SeededPrng("guid-seed-b"), "balanced");
    expect(a.canaryGuid).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(a.canaryGuid).not.toBe(b.canaryGuid);
    expect(a.code).toContain(a.canaryGuid);
    expect(a.expectedDigest).toBeGreaterThan(0);
  });

  it("canary tokens never match the AWS access-key shape", () => {
    const canary = generateCanaryHoneypot(new SeededPrng("canary-seed"), "bankrupt");
    for (const token of canary.syntheticCanaryTokens) {
      expect(AWS_KEY_RE.test(token.split("_")[0] ?? token)).toBe(false);
      expect(token.startsWith("ghp_")).toBe(false);
      expect(token.startsWith("sk-")).toBe(false);
    }
    expect(canary.syntheticCanaryTokens.length).toBeGreaterThan(0);
  });
});
