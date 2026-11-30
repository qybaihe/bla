import { describe, expect, it } from "vitest";
import * as vm from "node:vm";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";

const SECRET = "sk_live_rb2_secret_9911";
const SOURCE = `
const SECRET = "${SECRET}";
function getSecret(label) { return SECRET + ":" + label; }
const makeToken = () => "${SECRET}";
module.exports = { getSecret, makeToken };
`;

function loadCjs(code: string): {
  getSecret: (label: string) => string;
  makeToken: () => string;
} {
  const module = { exports: {} as { getSecret: (label: string) => string; makeToken: () => string } };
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
  new vm.Script(code, { filename: "hardened.cjs" }).runInContext(ctx, { timeout: 5000 });
  return module.exports;
}

function findSeedDecl(code: string): { name: string; base: number } {
  const m = /const\s+(runtimeSeed[A-Za-z0-9_$]*)\s*=\s*(\d+)\s*\^/.exec(code);
  expect(m, "expected a runtimeSeed const declaration").not.toBeNull();
  return { name: m![1]!, base: Number(m![2]) };
}

describe("JS module seed couples all 32 bits into string decoding and opaque guards", () => {
  it("breaks execution when an attacker pins only the seed low byte", () => {
    const out = transformJavaScriptWithBlaShield(SOURCE, {
      intensity: "bankrupt",
      seed: "rb2-low-byte-pin",
      sourceType: "commonjs",
      selfSeal: true,
    });
    expect(loadCjs(out.code).getSecret("ok")).toBe(`${SECRET}:ok`);

    const { name, base } = findSeedDecl(out.code);
    const pinned = out.code.replace(
      new RegExp(`(const\\s+${name}\\s*=\\s*)[^;]+;`),
      `$1${(base & 255) | 1};`,
    );
    expect(pinned).not.toBe(out.code);

    let result: string | undefined;
    let threw = false;
    try {
      result = loadCjs(pinned).getSecret("ok");
    } catch {
      threw = true;
    }
    expect(threw || result !== `${SECRET}:ok`).toBe(true);
  });

  it("corrupts masked strings when bits 8..31 of the module seed are altered while keeping the low byte", () => {
    const out = transformJavaScriptWithBlaShield(SOURCE, {
      intensity: "bankrupt",
      seed: "rb2-high-bits",
      sourceType: "commonjs",
      selfSeal: true,
    });
    const { name, base } = findSeedDecl(out.code);
    const tampered = out.code.replace(
      `const ${name} = ${base} ^`,
      `const ${name} = ${base ^ 0x00100000} ^`,
    );
    expect(tampered).not.toBe(out.code);

    let result: string | undefined;
    let threw = false;
    try {
      result = loadCjs(tampered).getSecret("ok");
    } catch {
      threw = true;
    }
    expect(threw || result !== `${SECRET}:ok`).toBe(true);
  });

  it("keeps detached fn.toString() evaluation equivalent when module seed is absent", () => {
    const out = transformJavaScriptWithBlaShield(SOURCE, {
      intensity: "bankrupt",
      seed: "rb2-detached",
      sourceType: "commonjs",
      selfSeal: true,
    });
    const mod = loadCjs(out.code);
    const detached = new Function(`return (${mod.makeToken.toString()});`)() as () => string;
    expect(detached()).toBe(SECRET);
  });
});
