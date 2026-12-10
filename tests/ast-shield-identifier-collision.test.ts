import * as vm from "node:vm";
import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import {
  pickUnusedIdentifier,
  transformJavaScriptWithBlaShield,
} from "../src/shields/javascript/ast-shield.js";

const HINT = "runtimeSeed";

function natural(seed: string): string {
  return new SeededPrng(seed).identifier({ style: "camel", hint: HINT, entropy: 4 });
}

function naturalShieldNames(seed: string): { seedName: string; epochName: string } {
  const probe = transformJavaScriptWithBlaShield("module.exports = { ok: () => 1 };\n", {
    intensity: "bankrupt",
    seed,
    sourceType: "commonjs",
  });
  const seedName = /const\s+(runtimeSeed[A-Za-z0-9_$]*)\s*=/.exec(probe.code)?.[1];
  const epochName = /var\s+(runtimeEpoch[A-Za-z0-9_$]*)\s*=/.exec(probe.code)?.[1];
  expect(seedName).toBeDefined();
  expect(epochName).toBeDefined();
  return { seedName: seedName!, epochName: epochName! };
}

function runCjs(code: string): unknown {
  const module = { exports: {} as { run?: () => unknown } };
  const ctx = vm.createContext({ module, exports: module.exports, console, Buffer, process });
  new vm.Script(code, { filename: "fixture.cjs" }).runInContext(ctx, { timeout: 5000 });
  return module.exports.run!();
}

describe("injected seed identifiers avoid customer names", () => {
  it("keeps the natural draw when nothing collides", () => {
    const seed = "collision-free-program";
    expect(pickUnusedIdentifier(new SeededPrng(seed), HINT, () => false)).toBe(natural(seed));
  });

  it("redraws away from a name the source already declares", () => {
    const seed = "collision-taken-program";
    const takenName = natural(seed);
    const picked = pickUnusedIdentifier(new SeededPrng(seed), HINT, (name) => name === takenName);

    expect(picked).not.toBe(takenName);
    expect(picked).toMatch(/^runtimeSeed/);
  });

  it("hardens and runs a program that declares the natural seed and epoch names", () => {
    const seed = "e2e-top-level-seed-collision";
    const { seedName, epochName } = naturalShieldNames(seed);
    const source = `
function ${seedName}() { return 11; }
function ${epochName}() { return 31; }
const SECRET = "sk_live_identifier_collision_42";
function compute() {
  return SECRET + ":" + (${seedName}() + ${epochName}());
}
module.exports = { ${seedName}, ${epochName}, run: compute };
`;
    const expected = runCjs(source);
    const hardened = transformJavaScriptWithBlaShield(source, {
      intensity: "bankrupt",
      seed,
      sourceType: "commonjs",
    });

    expect(new RegExp(`const\\\\s+${seedName}\\\\s*=`).test(hardened.code)).toBe(false);
    expect(new RegExp(`var\\\\s+${epochName}\\\\s*=`).test(hardened.code)).toBe(false);
    expect(runCjs(hardened.code)).toBe(expected);
  });

  it("avoids a nested parameter that would shadow the hoisted seed read", () => {
    const seed = "e2e-nested-epoch-shadow";
    const { epochName } = naturalShieldNames(seed);
    const source = `
const SECRET = "sk_live_nested_shadow_99";
function compute(${epochName}) {
  return SECRET + ":" + ${epochName};
}
module.exports = { run: () => compute(7) };
`;
    const expected = runCjs(source);
    const hardened = transformJavaScriptWithBlaShield(source, {
      intensity: "bankrupt",
      seed,
      sourceType: "commonjs",
    });

    expect(runCjs(hardened.code)).toBe(expected);
  });
});
