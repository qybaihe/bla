import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { generateChaffPayloads } from "../src/shields/chaff/chaff-generator.js";
import { emitCompileTimeNativeHeader } from "../src/shields/formats/headers.js";

/**
 * Chaff payload symbol names are emitted as C `static const char` / Rust
 * `pub static` declarations. `generateChaffPayloads` drew each name
 * independently from a small identifier space, so two payloads in one call
 * could collide — and a colliding seed produced duplicate declarations that
 * do not compile.
 */
describe("chaff symbol names are unique per call", () => {
  it("never repeats a symbolName across a bankrupt call", () => {
    // `chaff-col-13345` produced a duplicate at bankrupt before the fix.
    for (const seed of ["chaff-col-13345", "chaff-det", "chaff-cats", "hdr-17915"]) {
      const payloads = generateChaffPayloads(new SeededPrng(seed), "bankrupt");
      const names = payloads.map((p) => p.symbolName);
      expect(new Set(names).size, seed).toBe(names.length);
    }
  });

  it("emits unique C header symbols for a seed that used to collide", () => {
    const header = emitCompileTimeNativeHeader("c", { intensity: "bankrupt", seed: "hdr-17915" });
    const keys = [...header.content.matchAll(/^static const char (\w+)\[\]/gm)].map((m) => m[1]);
    expect(keys.length).toBeGreaterThan(0);
    expect(new Set(keys).size, "duplicate C static const symbol").toBe(keys.length);
  });

  it("emits unique Rust header symbols for the same seed (uppercase form)", () => {
    const header = emitCompileTimeNativeHeader("rust", { intensity: "bankrupt", seed: "hdr-17915" });
    const keys = [...header.content.matchAll(/^pub static (\w+)/gm)].map((m) => m[1]);
    expect(keys.length).toBeGreaterThan(0);
    expect(new Set(keys).size, "duplicate Rust pub static symbol").toBe(keys.length);
  });
});
