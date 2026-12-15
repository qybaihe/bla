import { describe, expect, it } from "vitest";
import { protectPythonSource } from "../src/shields/formats/python.js";

// SF-13: the self-seal block must reach __import__ through the private builtins
// alias, never as a bare name a customer module can rebind.
describe("python self-seal builtins alias", () => {
  it("emits no bare __import__ calls", () => {
    const out = protectPythonSource("VALUE = 7\n", {
      intensity: "bankrupt",
      seed: "sf13-seed",
      selfSeal: true,
    });
    expect(out.code).not.toMatch(/getattr\(__import__\(/);
    expect(out.code).not.toMatch(/=\s*__import__\("hashlib"\)/);
    expect(out.code).toMatch(/import builtins as \w+/);
  });
});
