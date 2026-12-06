import vm from "node:vm";
import { describe, expect, it } from "vitest";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";

/**
 * The self-seal digest reserves its low byte to `0x00` on an intact run so the
 * AST shield can couple a build-time key byte into string decoding. When the
 * measurement cannot run at all — no `require`, no `node:crypto`, a browser-like
 * host — soft mode reported `digest = 0`, and the seed expression treats `0` as
 * tampering by folding `0x9e3779b9` into the key. Every masked string constant
 * then decoded to the wrong text while the program kept running, which is worse
 * than failing closed: no exception, only wrong routes, wrong comparisons and
 * wrong URLs.
 *
 * The library API is the reachable path (`selfSeal: true` with no sibling list
 * selects soft mode); `bla harden` always requests hard-fail.
 */

const SOURCE = `
const ROUTE = "https://api.example.test/v1/license";
const ROLE = "admin";
exports.route = ROUTE;
exports.isAdmin = function (role) { return role === ROLE; };
`;

function transform(): string {
  const result = transformJavaScriptWithBlaShield(SOURCE, {
    intensity: "bankrupt",
    seed: "unmeasured-seal",
    selfSeal: true,
  }) as { code?: string } | string;
  return typeof result === "string" ? result : (result.code ?? "");
}

describe("self-seal soft mode does not corrupt masked strings", () => {
  it("keeps the constants intact when the digest cannot be measured", () => {
    const code = transform();
    expect(code.length).toBeGreaterThan(0);

    const module = { exports: {} as Record<string, unknown> };
    // Deliberately no `require`, `Buffer` or `process`: the seal's measurement
    // throws, which is the state soft mode has to survive.
    const sandbox = { module, exports: module.exports, console };

    vm.runInNewContext(code, sandbox, { timeout: 10_000 });

    expect(module.exports.route).toBe("https://api.example.test/v1/license");
    expect((module.exports.isAdmin as (role: string) => boolean)("admin")).toBe(true);
    expect((module.exports.isAdmin as (role: string) => boolean)("guest")).toBe(false);
  }, 20_000);
});
