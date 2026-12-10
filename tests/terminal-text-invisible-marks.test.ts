import { describe, expect, it } from "vitest";
import { sanitizeTerminalText } from "../src/core/terminal-text.js";

/**
 * `sanitizeTerminalText` exists so a crafted artifact-derived name cannot hide
 * or reorder a line. It already covered control/bidi/zero-width marks, but
 * combining diacritical marks, variation selectors and the invisible operators
 * (U+206A-U+206F) survived — none of which carry an escape byte, so they did not
 * trip the existing class while still letting a name overprint or invisibly
 * change. They are replaced now; the zero-width joiner stays, since it is
 * structural in emoji sequences.
 */

describe("sanitizeTerminalText invisible marks", () => {
  it("removes combining diacritical marks, variation selectors and invisible operators", () => {
    expect(sanitizeTerminalText("a\u0300b\ufe0fb\u206aX")).toBe("a?b?b?X");
  });

  it("keeps ordinary text and the zero-width joiner that emoji sequences need", () => {
    expect(sanitizeTerminalText("plain-name.js")).toBe("plain-name.js");
    expect(sanitizeTerminalText("x\u200dy")).toBe("x\u200dy");
  });

  it("still strips the marks it already covered", () => {
    expect(sanitizeTerminalText("a\u200bb\u202ec\u061cd\ufeffe")).toBe("a?b?c?d?e");
  });
});
