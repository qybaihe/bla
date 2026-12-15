import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import {
  containsHoneySourceMap,
  deriveHoneyMapLiterals,
  derivePseudoCanaryGuid,
  isHoneySourceMapObject,
} from "../src/shields/formats/honey-sourcemap-shape.js";

/**
 * Contract for the seed-derived honey-map vocabulary and its structural
 * recognizer. The recognizer must accept every map the generator can produce
 * (for any seed) and must not accept ordinary source maps, including ones whose
 * paths happen to contain words like "schema" or "legacy".
 */

describe("honey source map literals and recognizer stay in step", () => {
  it("derives a custom-scheme source root and a pseudo canary GUID", () => {
    const lit = deriveHoneyMapLiterals(new SeededPrng("honey-shape"));
    expect(lit.sourceRoot).toMatch(/^[a-z][a-z0-9.+-]*:\/\/[a-z0-9._-]+\/$/);
    expect(lit.sources).toHaveLength(3);
    expect(lit.sources.every((s) => s.startsWith("src/"))).toBe(true);
    expect(lit.canaryGuid).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  });

  it("never emits the legacy fixed literals that strippers matched on", () => {
    for (const seed of ["a", "b", "c", "d", "e", "f"]) {
      const lit = deriveHoneyMapLiterals(new SeededPrng(seed));
      expect(lit.sourceRoot).not.toBe("enclave://tee-runtime/");
      expect(lit.sources.join("\n")).not.toContain("src/enclave/hardware-tpm2-bridge");
      expect(lit.sources.join("\n")).not.toContain("src/enclave/vsock-attestation-client");
    }
  });

  it("recognizes the maps it derives for every seed", () => {
    for (const seed of ["a", "b", "c", "d", "e", "f"]) {
      const lit = deriveHoneyMapLiterals(new SeededPrng(seed));
      const map = {
        version: 3,
        file: "app.js",
        sourceRoot: lit.sourceRoot,
        sources: lit.sources,
        sourcesContent: ["// decoy", "// decoy", "// decoy"],
        names: [],
        mappings: "AAAA;AACA;AACA",
      };
      expect(isHoneySourceMapObject(map)).toBe(true);
    }
  });

  it("does not recognize a real bundler map as a honey map", () => {
    const bundlerMap = {
      version: 3,
      file: "app.js",
      sourceRoot: "webpack:///",
      sources: ["webpack://bla/./src/schema/legacy.ts", "webpack://bla/./src/index.ts", "webpack://bla/./src/util.ts"],
      sourcesContent: ["export const a = 1;", "export const b = 2;", "export const c = 3;"],
      names: [],
      mappings: "AAAA,SAASA",
    };
    expect(isHoneySourceMapObject(bundlerMap)).toBe(false);
  });

  it("derives a different pseudo canary GUID per seed", () => {
    const guids = new Set(
      ["a", "b", "c", "d"].map((seed) => derivePseudoCanaryGuid(new SeededPrng(seed))),
    );
    expect(guids.size).toBeGreaterThan(1);
  });

  it("finds an inline honey map and ignores an inline real map", () => {
    const lit = deriveHoneyMapLiterals(new SeededPrng("inline"));
    const honey = {
      version: 3,
      file: "app.js",
      sourceRoot: lit.sourceRoot,
      sources: lit.sources,
      sourcesContent: ["// decoy", "// decoy", "// decoy"],
      names: [],
      mappings: "AAAA;AACA;AACA",
    };
    const honeyDirective = `//# sourceMappingURL=data:application/json;charset=utf-8;base64,${Buffer.from(JSON.stringify(honey), "utf8").toString("base64")}`;
    expect(containsHoneySourceMap(honeyDirective)).toBe(true);

    const real = {
      version: 3,
      file: "app.js",
      sourceRoot: "",
      sources: ["src/index.ts"],
      sourcesContent: ["export const a = 1;"],
      names: [],
      mappings: "AAAA",
    };
    const realDirective = `//# sourceMappingURL=data:application/json;charset=utf-8;base64,${Buffer.from(JSON.stringify(real), "utf8").toString("base64")}`;
    expect(containsHoneySourceMap(realDirective)).toBe(false);
  });
});
