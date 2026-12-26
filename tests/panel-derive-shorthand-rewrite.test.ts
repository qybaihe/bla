import { parse } from "@babel/parser";
import { describe, expect, it } from "vitest";
import { rewriteStablePanelDeriveSymbols } from "../src/engine/panel-derive-abi-lint.js";

function parseOk(code: string): void {
  expect(() =>
    parse(code, { sourceType: "unambiguous", plugins: ["decorators-legacy"] }),
  ).not.toThrow();
}

describe("panel-derive rewrite shorthand and property keys", () => {
  it("expands a shorthand export so the local binding renames but the key stays", () => {
    const source =
      "function deriveLocal(x) { return x; }\nmodule.exports = { deriveLocal };\n";
    const out = rewriteStablePanelDeriveSymbols(source, "panel-seed");
    const to = out.renames.find((r) => r.from === "deriveLocal")!.to;
    expect(out.rewrote).toBe(true);
    expect(out.code).toContain(`module.exports = { deriveLocal: ${to} };`);
    expect(out.code).toContain(`function ${to}(x)`);
    parseOk(out.code);
  });

  it("handles shorthand destructuring without renaming the source key", () => {
    const source =
      "function deriveLocal() { return 1; }\nfunction read(api) {\n  const { deriveLocal } = api;\n  return deriveLocal;\n}\nconst api = { deriveLocal };\n";
    const out = rewriteStablePanelDeriveSymbols(source, "panel-seed");
    const to = out.renames.find((r) => r.from === "deriveLocal")!.to;
    expect(out.code).toContain(`const { deriveLocal: ${to} } = api;`);
    expect(out.code).toContain(`return ${to};`);
    expect(out.code).toContain(`const api = { deriveLocal: ${to} };`);
    parseOk(out.code);
  });

  it("never rewrites a non-computed object property key or qualified member name", () => {
    const source =
      "function deriveLocal() { return 1; }\nconst bag = { deriveLocal: deriveLocal };\nconst x = bag.deriveLocal;\n";
    const out = rewriteStablePanelDeriveSymbols(source, "panel-seed");
    const to = out.renames.find((r) => r.from === "deriveLocal")!.to;
    expect(out.code).toContain(`const bag = { deriveLocal: ${to} };`);
    expect(out.code).toContain("const x = bag.deriveLocal;");
    parseOk(out.code);
  });
});
