import { describe, expect, it } from "vitest";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";

/**
 * The JS shield injects identifiers, opaque constants and decoys from a PRNG.
 * The engine always resolves a per-project seed before calling, so the CLI and
 * MCP paths are reproducible — but `JsTransformOptions.seed` is optional at the
 * library boundary. When it is omitted the shield used to mint a fresh random
 * seed per call (`generateProjectSeed` → `randomBytes`), so two transforms of
 * the same source produced different bytes. A build that is not reproducible
 * breaks the release contract the seeded path relies on.
 */
const SOURCE = "function add(a, b) { return a + b; }\nmodule.exports = { add };\n";

describe("JS shield is deterministic without an explicit seed", () => {
  it("two seedless transforms of the same source are byte-identical", () => {
    const first = transformJavaScriptWithBlaShield(SOURCE, { sourceType: "commonjs" });
    const second = transformJavaScriptWithBlaShield(SOURCE, { sourceType: "commonjs" });

    expect(second.code).toBe(first.code);
  });

  it("a different source still yields a different stream", () => {
    const a = transformJavaScriptWithBlaShield(SOURCE, { sourceType: "commonjs" });
    const b = transformJavaScriptWithBlaShield(
      "function sub(a, b) { return a - b; }\nmodule.exports = { sub };\n",
      { sourceType: "commonjs" },
    );

    expect(b.code).not.toBe(a.code);
  });

  it("an explicit seed still overrides the default", () => {
    const seeded = transformJavaScriptWithBlaShield(SOURCE, { sourceType: "commonjs", seed: "alpha" });
    const seedless = transformJavaScriptWithBlaShield(SOURCE, { sourceType: "commonjs" });

    expect(seedless.code).not.toBe(seeded.code);
  });
});