import { describe, expect, it } from "vitest";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";

/**
 * Prompt-completion-poison emits decoy functions named
 * `$<2hex><Pascal>_<2hex><i>` and, inside each, a string literal
 * `symbol: "$<same name>"`. The AST scrub renames the *bindings* to fresh
 * identifiers but never touched string contents, so the family's entire
 * sort-poisoning shape stayed greppable in hardened output in one regex
 * pass — exactly what the scrub exists to prevent ("zero greppable
 * template stems"). The existing anti-deblind test only collects binding
 * names, so it cannot see the surviving literal.
 */

const DOLLAR_DECOY = /\$[0-9a-f]{2}[A-Z][A-Za-z0-9]*_[0-9a-f]{2}\d+/;

describe("prompt-poison dollar shape does not survive in string literals", () => {
  it("scrubs the symbol string together with its binding", () => {
    const out = transformJavaScriptWithBlaShield(
      "export function greet(x) { return x + 1; }\n",
      { intensity: "bankrupt", seed: "dollar-scrub-seed" },
    );
    expect(DOLLAR_DECOY.test(out.code)).toBe(false);
    // The decoy functions still exist under fresh names (their return
    // objects keep a symbol field, now carrying the fresh name).
    expect(out.code).toContain("symbol:");
  });
});
