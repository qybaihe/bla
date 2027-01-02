import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import type { ProtectionIntensity } from "../src/core/types.js";
import { generateEvidenceContractPoison } from "../src/shields/deception/evidence-contract-poison.js";
import { generatePromptCompletionPoison } from "../src/shields/deception/prompt-completion-poison.js";
import { generateShadowBusinessLogic } from "../src/shields/deception/shadow-business-logic.js";

const intensities: readonly ProtectionIntensity[] = [
  "stealth",
  "balanced",
  "maximum",
  "bankrupt",
];

describe("deception reports are derived from emitted code", () => {
  it("reports decoyConstantsCount equal to emitted const/let declarations", () => {
    for (const intensity of intensities) {
      const res = generateShadowBusinessLogic(
        new SeededPrng(`shadow-count-${intensity}`),
        intensity,
      );
      const actual = (res.code.match(/\b(?:const|let)\b/g) ?? []).length;
      expect(actual, intensity).toBeGreaterThan(0);
      expect(res.decoyConstantsCount, intensity).toBe(actual);
    }
  });

  it("keeps prompt-completion rank prefixes unique across 10k seeds", () => {
    for (let i = 0; i < 10_000; i++) {
      const res = generatePromptCompletionPoison(
        new SeededPrng(`rank-unique-${i}`),
        "bankrupt",
      );
      const ranks = res.prioritySortedSymbols.map((symbol) => symbol.slice(1, 3));
      if (new Set(ranks).size !== ranks.length) {
        throw new Error(`duplicate rank prefix at seed rank-unique-${i}: ${ranks.join(",")}`);
      }
    }
  });

  it("emits the decoy confidence score in evidence contract JSON", () => {
    const res = generateEvidenceContractPoison(
      new SeededPrng("evidence-confidence"),
      "bankrupt",
    );
    expect(res.lures.length).toBeGreaterThan(0);
    for (const lure of res.lures) {
      expect(res.code).toContain(`"confidence":${lure.decoyConfidenceScore}`);
    }
  });
});
