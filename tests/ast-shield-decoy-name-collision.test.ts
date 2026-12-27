import * as vm from "node:vm";
import { describe, expect, it, vi } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";

function runScript(code: string): unknown {
  const ctx = vm.createContext({ console, Buffer, process }) as Record<string, unknown>;
  new vm.Script(code, { filename: "fixture.js" }).runInContext(ctx, { timeout: 5000 });
  return ctx.__result;
}

describe("injected decoy names avoid customer program-level bindings", () => {
  it("redraws an injected decoy name that collides with a customer program-level binding", () => {
    // Classic-script carriers keep every program-level customer binding name
    // (they are globals other scripts read). A `const` is not in the export
    // set or the rename ledger, so only the customer-name check prevents a
    // duplicate top-level declaration (a load-time SyntaxError).
    const collision = "secureSessionToken";
    const source = `
const ${collision} = 7;
function run() {
  return ${collision};
}
globalThis.__result = run();
`;
    const original = SeededPrng.prototype.identifier;
    let forced = false;
    const spy = vi.spyOn(SeededPrng.prototype, "identifier").mockImplementation(function (
      this: SeededPrng,
      prefixOrOptions?: unknown,
      maybeOptions?: { readonly hint?: string },
    ) {
      const options =
        typeof prefixOrOptions === "object" && prefixOrOptions !== null
          ? (prefixOrOptions as { readonly style?: string; readonly hint?: string })
          : undefined;
      if (
        !forced &&
        options !== undefined &&
        !("hint" in options) &&
        (options.style === "camel" || options.style === "privateCamel")
      ) {
        forced = true;
        return collision;
      }
      return (original as (...args: unknown[]) => string).call(
        this,
        prefixOrOptions,
        maybeOptions,
      );
    });
    try {
      const hardened = transformJavaScriptWithBlaShield(source, {
        intensity: "bankrupt",
        seed: "decoy-collision-seed",
        sourceType: "script",
      });
      expect(forced).toBe(true);
      expect(runScript(hardened.code)).toBe(7);
    } finally {
      spy.mockRestore();
    }
  });
});
