import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import {
  containsHoneySourceMap,
  deriveHoneyMapLiterals,
} from "../src/shields/formats/honey-sourcemap-shape.js";

/**
 * A hostile JS file can carry a giant base64 sourceMappingURL payload. The
 * recognizer used to decode every match at full size before testing its shape,
 * so one file could force an unbounded base64 decode + JSON.parse. It must
 * skip oversized payloads instead; an unrecognized map stays reported as a real
 * source leak by the auditor (the conservative verdict).
 */
describe("honey source map recognizer bounds its base64 decode", () => {
  it("skips an oversized inline map instead of decoding it", () => {
    const lit = deriveHoneyMapLiterals(new SeededPrng("oversized-map"));
    const map = {
      version: 3,
      file: "app.js",
      sourceRoot: lit.sourceRoot,
      sources: lit.sources,
      // Padding pushes the JSON well past the decode cap while keeping the
      // exact honey-map shape, so only the size guard can reject it.
      sourcesContent: [
        `// ${"A".repeat(2 * 1024 * 1024)}`,
        "// decoy",
        "// decoy",
      ],
      names: [],
      mappings: "AAAA;AACA;AACA",
    };
    const directive = `//# sourceMappingURL=data:application/json;base64,${Buffer.from(
      JSON.stringify(map),
      "utf8",
    ).toString("base64")}`;

    expect(containsHoneySourceMap(directive)).toBe(false);
  });

  it("still recognizes a normal-sized honey map", () => {
    const lit = deriveHoneyMapLiterals(new SeededPrng("normal-map"));
    const map = {
      version: 3,
      file: "app.js",
      sourceRoot: lit.sourceRoot,
      sources: lit.sources,
      sourcesContent: ["// decoy", "// decoy", "// decoy"],
      names: [],
      mappings: "AAAA;AACA;AACA",
    };
    const directive = `//# sourceMappingURL=data:application/json;base64,${Buffer.from(
      JSON.stringify(map),
      "utf8",
    ).toString("base64")}`;

    expect(containsHoneySourceMap(directive)).toBe(true);
  });
});
