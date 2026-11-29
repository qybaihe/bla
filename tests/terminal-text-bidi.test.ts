import { describe, expect, it } from "vitest";
import { sanitizeTerminalText } from "../src/core/terminal-text.js";

describe("terminal text sanitization — bidi and separators", () => {
  it("replaces bidi controls and Unicode line/paragraph separators", () => {
    const raw = "ok\u202Eevil\u2066x\u2069\u2028line\u2029para";
    const safe = sanitizeTerminalText(raw);
    expect(safe).not.toMatch(/[\u2028\u2029\u202a-\u202e\u2066-\u2069]/);
    expect(safe).toBe("ok?evil?x??line?para");
  });

  it("keeps ordinary paths and newlines untouched", () => {
    expect(sanitizeTerminalText("dist/a.js\nnext\tcol")).toBe("dist/a.js\nnext\tcol");
  });
});