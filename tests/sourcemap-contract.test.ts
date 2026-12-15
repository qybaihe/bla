import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { generateChaffPayloads } from "../src/shields/chaff/chaff-generator.js";
import {
  containsHoneySourceMap,
  isHoneySourceMapObject,
} from "../src/shields/formats/honey-sourcemap-shape.js";
import { generateHoneySourceMap } from "../src/shields/formats/sourcemap.js";

/**
 * Contract for the honey source map emitter: a valid SourceMap v3 document
 * whose recognizer agrees with the generator. The generator and the recognizer
 * live in different modules, so only a test that runs both can catch a drift
 * between "what BLA emits" and "what BLA recognizes".
 */

function emit(seed = "sourcemap-contract", lineCount = 12) {
  const prng = new SeededPrng(seed);
  return generateHoneySourceMap("app.js", lineCount, prng, generateChaffPayloads(prng, "balanced"));
}

describe("the honey source map emitter produces a valid, recognizable SourceMap v3", () => {
  it("emits a v3 map with the decoy sources and contents the recognizer expects", () => {
    const { mapObject } = emit();
    expect(mapObject.version).toBe(3);
    expect(mapObject.file).toBe("app.js");
    expect(mapObject.sources).toHaveLength(3);
    expect(mapObject.sourcesContent).toHaveLength(3);
    expect(mapObject.names.length).toBeGreaterThanOrEqual(3);
    expect(mapObject.mappings.split(";")).toHaveLength(12);
    expect(isHoneySourceMapObject(mapObject)).toBe(true);
  });

  it("keeps the inline directive and the map object in sync", () => {
    const { jsonString, inlineDirective } = emit();
    expect(inlineDirective.startsWith("//# sourceMappingURL=data:application/json;charset=utf-8;base64,")).toBe(true);
    const base64 = inlineDirective.slice(inlineDirective.indexOf("base64,") + "base64,".length);
    expect(Buffer.from(base64, "base64").toString("utf8")).toBe(jsonString);
    expect(containsHoneySourceMap(`console.log(1);\n${inlineDirective}\n`)).toBe(true);
  });

  it("clamps the mapping count instead of emitting an empty mappings string", () => {
    expect(emit("sourcemap-clamp-low", 0).mapObject.mappings.split(";")).toHaveLength(1);
    expect(emit("sourcemap-clamp-high", 5000).mapObject.mappings.split(";")).toHaveLength(500);
  });

  it("does not recognize a real source map as a honey map", () => {
    const real = {
      version: 3,
      file: "app.js",
      sourceRoot: "",
      sources: ["src/index.ts", "src/app.ts", "src/util.ts"],
      sourcesContent: ["export const a = 1;", "export const b = 2;", "export const c = 3;"],
      names: [],
      mappings: "AAAA,SAASA",
    };
    expect(isHoneySourceMapObject(real)).toBe(false);
    expect(containsHoneySourceMap("console.log(1);")).toBe(false);
  });
});
