import vm from "node:vm";
import { describe, expect, it } from "vitest";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";

/**
 * The passes after the literal pass skip the expressions the shield generated,
 * and the injected runtime is renamed from the references Babel recorded. Both
 * are only sound while every customer reference is still found, so this program
 * puts bindings of each kind next to (and named like the locals of) masked
 * strings, and is run before and after.
 */
const PROGRAM = `
const s = "first masked string literal", m = 70000, c = [m, 0x9e3779b9];
function r(f, { i, l: [w] = ["default list entry"] } = { i: "default object entry" }) {
  let k = f + i + w;
  for (const [key, value] of Object.entries({ alpha: s, beta: \`tpl \${k} and \${m} tail\` })) {
    k += key + value + ((x) => x + "arrow body string")(key);
  }
  return k;
}
class Ledger { #total = 40000; tag = "ledger field tag"; add(n) { this.#total += n; return this; } get sum() { return this.#total; } }
const handler = () => "handler result text";
let late; ({ late } = { late: "destructured assignment" });
const count = (n) => (n > 0 ? count(n - 1) + "step text" : "");
if (m > 100) { late += "guarded statement"; }
module.exports = {
  text: r("call argument text"), sum: new Ledger().add(m).sum, tag: new Ledger().tag,
  names: [r, Ledger, handler, new Ledger().constructor].map((value) => Reflect.get(value, ["na", "me"].join(""))),
  made: handler(), late, c, count: count(3), re: /^[a-z]+$/.test("letters"),
};
`;

function run(code: string): unknown {
  const module = { exports: {} as unknown };
  vm.runInNewContext(`(function (module, exports, require) {${code}\n})`, {
    console,
    setTimeout,
    TextEncoder,
    TextDecoder,
  })(module, module.exports, () => ({}));
  return JSON.parse(JSON.stringify(module.exports));
}

describe("JS shield skips generated expressions, not customer code", () => {
  const expected = run(PROGRAM);
  for (const intensity of ["stealth", "balanced", "maximum", "bankrupt"] as const) {
    it(`runs identically at ${intensity}`, () => {
      for (const seed of ["hot-a", "hot-b", "hot-c"]) {
        const { code } = transformJavaScriptWithBlaShield(PROGRAM, {
          seed,
          intensity,
          filename: "app.cjs",
        });
        expect(run(code)).toEqual(expected);
        // Customer bindings are still renamed.
        expect(/\b(?:const handler|class Ledger|let late)\b/.exec(code)?.[0]).toBeUndefined();
      }
    });
  }
});
