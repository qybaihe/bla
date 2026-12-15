import { describe, expect, it } from "vitest";
import { serializeBunModuleGraph, type BunDecoyModule } from "../src/shields/formats/bun-standalone.js";
import { REA_INTERNAL_LIMITS } from "../src/identity.js";

// SF-21 (Bun part): the public serializer must fail closed with a named error
// instead of RangeError/OOM when counts or offsets exceed REA budgets.
function mod(name: string): BunDecoyModule {
  return {
    name: Buffer.from(name, "utf8"),
    contents: Buffer.from("x", "utf8"),
    encoding: 0,
    loader: 1,
    moduleFormat: 1,
    side: 0,
  };
}

describe("Bun serializer caps", () => {
  it("refuses more modules than the REA budget", () => {
    const count = REA_INTERNAL_LIMITS.BUN_MAX_MODULE_COUNT + 1;
    const modules = Array.from({ length: count }, (_, i) => mod(`m${i}.js`));
    expect(() => serializeBunModuleGraph({ modules, entryPointId: 0, compileExecArgv: Buffer.alloc(0) }))
      .toThrow(/module count|Bun.*cap|exceeds/i);
  });

  it("refuses cumulative bytes beyond the retained budget", () => {
    const big = Buffer.alloc(300 * 1024 * 1024, 0x61);
    expect(() =>
      serializeBunModuleGraph({
        modules: [{ ...mod("big.js"), contents: big }],
        entryPointId: 0,
        compileExecArgv: Buffer.alloc(0),
      }),
    ).toThrow(/bytes|cap|exceeds|retained/i);
  });

  it("serializes an ordinary graph", () => {
    const out = serializeBunModuleGraph({
      modules: [mod("entry.js")],
      entryPointId: 0,
      compileExecArgv: Buffer.alloc(0),
    });
    expect(out.length).toBeGreaterThan(0);
  });
});
