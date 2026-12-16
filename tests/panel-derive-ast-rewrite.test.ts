import { describe, expect, it } from "vitest";
import { rewriteStablePanelDeriveSymbols } from "../src/engine/panel-derive-abi-lint.js";

// SF-18 (panel part): the rewrite must touch identifiers only. The same
// spelling inside a string literal or a comment is data, not ABI, and must
// survive byte-exact.
describe("panel-derive rewrite scope", () => {
  it("renames identifiers but leaves strings and comments intact", () => {
    const source = [
      "// __vaultPanelDerive_r3 is mentioned in a comment",
      'const label = "__vaultPanelDerive_r3";',
      "function __vaultPanelDerive_r3(x) { return x; }",
      "const y = __vaultPanelDerive_r3(1);",
      "",
    ].join("\n");
    const out = rewriteStablePanelDeriveSymbols(source, "panel-seed");
    expect(out.rewrote).toBe(true);
    expect(out.code).toContain("// __vaultPanelDerive_r3 is mentioned in a comment");
    expect(out.code).toContain('const label = "__vaultPanelDerive_r3";');
    expect(out.code).not.toContain("function __vaultPanelDerive_r3(");
    expect(out.code).not.toContain("= __vaultPanelDerive_r3(1)");
  });

  it("leaves a source without panel symbols untouched", () => {
    const source = "export const x = 1;\n";
    const out = rewriteStablePanelDeriveSymbols(source, "panel-seed");
    expect(out).toEqual({ code: source, rewrote: false, renames: [] });
  });
});
