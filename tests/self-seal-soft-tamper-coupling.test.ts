import { describe, expect, it } from "vitest";
import * as vm from "node:vm";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";

/**
 * In soft mode the self-seal preamble records a detected tamper by setting bit 0
 * of the folded digest binding. But the opaque-predicate seed only tested
 * `binding !== 0`, so setting that bit left the seed (and every opaque guard)
 * unchanged — the tamper was written to a value nothing consumed. The seed must
 * observe the parity bit so a soft-mode tamper re-derives it, while an intact
 * run (bit 0 clear) keeps its seed.
 */

const SECRET = "sk_live_soft_tamper_7731";
const SOURCE = `
const SECRET = "${SECRET}";
function getSecret(label) { return SECRET + ":" + label; }
module.exports = { getSecret };
`;

function loadCjs(
  code: string,
  patchToString: boolean,
): { getSecret: (label: string) => string } {
  const module = { exports: {} as { getSecret: (label: string) => string } };
  const ctx = vm.createContext({
    module,
    exports: module.exports,
    console,
    Buffer,
    process,
    require: (id: string) => {
      if (id.startsWith("node:")) return require(id);
      throw new Error(`unexpected require ${id}`);
    },
  });
  if (patchToString) {
    // Defeat the env-fingerprint's `Function#toString` nativeness probe so the
    // soft-mode tamper flag flips without needing a real debugger attached.
    vm.runInContext('Function.prototype.toString = function () { return "function () {}"; };', ctx);
  }
  new vm.Script(code, { filename: "hardened.cjs" }).runInContext(ctx, { timeout: 5000 });
  return module.exports;
}

describe("self-seal soft-mode tamper reaches the opaque seed", () => {
  const out = transformJavaScriptWithBlaShield(SOURCE, {
    intensity: "bankrupt",
    seed: "soft-tamper-coupling",
    sourceType: "commonjs",
    selfSeal: true,
  });

  it("runs normally when the environment fingerprint is intact", () => {
    expect(loadCjs(out.code, false).getSecret("ok")).toBe(`${SECRET}:ok`);
  });

  it("re-derives the seed when a soft-mode tamper is detected", () => {
    let result: string | undefined;
    let threw = false;
    try {
      result = loadCjs(out.code, true).getSecret("ok");
    } catch {
      threw = true;
    }
    expect(threw || result !== `${SECRET}:ok`).toBe(true);
  });
});
