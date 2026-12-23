import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { generateSelfSealSnippet } from "../src/shields/runtime/self-seal.js";

describe("self-seal reader short-read honesty", () => {
  it("throws on a short read in hard mode", () => {
    const snippet = generateSelfSealSnippet(new SeededPrng("short-read-hard"), {
      hardFailOnSiblingMismatch: true,
    });
    const readBody = snippet.code.slice(
      snippet.code.indexOf("var _readRaw = function(p)"),
      snippet.code.indexOf("h.update("),
    );
    expect(readBody).toContain("if (off !== sz) throw new Error(\"integrity check failed\");");
    expect(readBody).not.toContain("subarray(0, off)");
  });

  it("does not silently hash a partial buffer in soft mode", () => {
    const snippet = generateSelfSealSnippet(new SeededPrng("short-read-soft"), {
      hardFailOnSiblingMismatch: false,
    });
    const readBody = snippet.code.slice(
      snippet.code.indexOf("var _readRaw = function(p)"),
      snippet.code.indexOf("h.update("),
    );
    expect(readBody).toContain("if (off !== sz) throw new Error(\"integrity check failed\");");
    expect(readBody).not.toContain("subarray(0, off)");
  });
});
