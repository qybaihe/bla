import { describe, expect, it } from "vitest";
import { collectDefenseScoreGaps } from "../src/engine/defense-score-honesty.js";

// An unknown injection status is not evidence that the shield planted a mapped
// section. Every sibling flag in the same gate treats "not `true`" as the
// conservative case; the native mapped-section flag must do the same so a
// trailer-only native layout (or a failed inspection) cannot report a higher
// score than the gate can justify (SECURITY.md: no score the tool did not
// verify).
const NATIVE = "native-elf" as const;

function gapIds(input: Parameters<typeof collectDefenseScoreGaps>[0]): string[] {
  return collectDefenseScoreGaps(input).map((g) => g.id);
}

describe("defense-score honesty: native mapped-section flag defaults conservatively", () => {
  it("applies the trailer-unmapped cap when the flag is undefined", () => {
    expect(gapIds({ detectedFormat: NATIVE } as never)).toContain("native-trailer-unmapped");
  });

  it("applies the trailer-unmapped cap when the flag is false", () => {
    expect(gapIds({ detectedFormat: NATIVE, nativeMappedSectionInjected: false } as never)).toContain(
      "native-trailer-unmapped",
    );
  });

  it("drops the cap only when the mapped section is confirmed injected", () => {
    expect(
      gapIds({ detectedFormat: NATIVE, nativeMappedSectionInjected: true } as never),
    ).not.toContain("native-trailer-unmapped");
  });
});
