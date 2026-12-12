import { describe, expect, it } from "vitest";
import { sanitizeAgentText } from "../src/shields/weave/weave-decoy.js";

/**
 * A file name is data on its way into an agent instruction. Control characters
 * are already stripped, but a bidi override or zero-width mark reorders or
 * hides the rendered line without an escape byte — a crafted name could hide a
 * directive in the sentence the agent reads. The terminal-formatter set is the
 * reference; keep the two in step.
 */
const INVISIBLE_MARKS = [
  "\u00ad",
  "\u061c",
  "\u180e",
  "\u200b",
  "\u200c",
  "\u200e",
  "\u200f",
  "\u202a",
  "\u202e",
  "\u2060",
  "\u2066",
  "\u2069",
  "\ufeff",
] as const;

describe("weave agent instructions cannot hide behind invisible marks", () => {
  it("removes the bidi and zero-width marks a file name could carry", () => {
    for (const mark of INVISIBLE_MARKS) {
      const codepoint = mark.codePointAt(0)!.toString(16);
      expect(sanitizeAgentText(`pricing${mark}table.ts`), `U+${codepoint}`).toBe("pricingtable.ts");
    }
  });

  it("keeps the zero-width joiner that is structural in emoji sequences", () => {
    expect(sanitizeAgentText("a\u200db")).toBe("a\u200db");
  });

  it("leaves ordinary path text alone", () => {
    expect(sanitizeAgentText("caf\u00e9/\u5b9a\u4ef7.ts")).toBe("caf\u00e9/\u5b9a\u4ef7.ts");
  });
});
