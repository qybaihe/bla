import { describe, expect, it, vi } from "vitest";
import {
  assertNoForbiddenMarkers,
  realisticIdentifier,
  type IdentifierStyle,
} from "../src/core/identifiers.js";
import { SeededPrng } from "../src/core/prng.js";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";

describe("customer-derived identifier hints", () => {
  const cases: ReadonlyArray<readonly [IdentifierStyle, string]> = [
    ["privateCamel", "bla"],
    ["privateCamel", "blank"],
    ["privateCamel", "blake"],
    ["privateCamel", "blaService"],
    ["snake", "blank"],
    ["snake", "blame"],
    ["snake", "myBla"],
    ["snake", "hasBlame"],
    ["camel", "_b_blala"],
    ["privateCamel", "bblala"],
    ["snake", "bblala"],
    ["privateCamel", "bBLAla"],
    ["snake", "bBLAla"],
    ["privateCamel", "_b00_aaala"],
    ["snake", "_b00_aaala"],
    ["camel", "_b00_aaala"],
    ["camel", "BBBx0LLbL_B"],
    ["privateCamel", "x0LLbL_B"],
  ];

  it.each(cases)("emits a clean %s identifier for hint %j without throwing", (style, hint) => {
    for (const seed of ["s1", "s2", "s3", "s4", "seed-1030"]) {
      const name = realisticIdentifier(new SeededPrng(seed), { style, hint });
      expect(name).toMatch(/^[A-Za-z_$][A-Za-z0-9_$]*$/);
      expect(() => assertNoForbiddenMarkers(name)).not.toThrow();
    }
  });

  it.each(["stealth", "balanced"] as const)(
    "hardens private customer bindings containing bla at %s and keeps runtime output",
    (intensity) => {
      const source = [
        "function run() {",
        "  var _bla = 10;",
        "  let _blank = 10;",
        "  const _blaService = 10;",
        "  let _bblala = 6;",
        "  const _b00_aaala = 6;",
        "  return _bla + _blank + _blaService + _bblala + _b00_aaala;",
        "}",
        "console.log(run());",
        "",
      ].join("\n");
      const out = transformJavaScriptWithBlaShield(source, {
        intensity,
        seed: "customer-bla-bindings",
        sourceType: "script",
      });
      expect(() => assertNoForbiddenMarkers(out.code)).not.toThrow();
      const log = vi.spyOn(console, "log").mockImplementation(() => {});
      try {
        new Function(out.code)();
        expect(log).toHaveBeenCalledWith(42);
      } finally {
        log.mockRestore();
      }
    },
  );
});
