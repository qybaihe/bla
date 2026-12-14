import { describe, expect, it } from "vitest";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";

/**
 * The comment scrambler preserves a fixed allowlist of tooling directives.
 * Several directives read by downstream formatters/linters/type-checkers
 * were missing, so scrambling silently changed shipped behavior:
 * `prettier-ignore` (formatter stops protecting the next node),
 * `/* global … *\/` + `/* exported … *\/` (ESLint global definitions —
 * scrambling undeclares the globals), `deno-lint-ignore`, and JSDoc
 * `/** @type … *\/` annotations consumed by checkJs.
 */

describe("comment scrambler keeps additional tooling directives verbatim", () => {
  it("preserves prettier-ignore, eslint global/exported, deno-lint-ignore, and JSDoc @type", () => {
    const src = [
      "// prettier-ignore",
      "const formatted = { a: 1 };",
      "/* global myLib, otherLib */",
      "/* exported myLib */",
      "// deno-lint-ignore no-console",
      "console.log(formatted, myLib);",
      "/** @type {string} */",
      "const label = 'x';",
      "module.exports = { formatted, label };",
    ].join("\n");
    const out = transformJavaScriptWithBlaShield(src, {
      intensity: "bankrupt",
      seed: "directive-gaps",
      sourceType: "commonjs",
    }).code;
    // Each directive must survive verbatim; a scrambled one silently
    // changes the consumer toolchain's behavior on the hardened file.
    expect(out).toContain("prettier-ignore");
    expect(out).toContain("global myLib");
    expect(out).toContain("exported myLib");
    expect(out).toContain("deno-lint-ignore");
    expect(out).toContain("@type {string}");
  });
});
