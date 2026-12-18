import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { buildParameterizedMbaBinaryAst } from "../src/shields/tarpit/mba-substitutions.js";
import * as t from "@babel/types";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";

describe("mode-0 string split predicate uses parameterized MBA identity (not tautology)", () => {
  it("buildParameterizedMbaBinaryAst builds an MBA expression tree (not a folded literal)", () => {
    const prng = new SeededPrng("mba-check");
    const expr = buildParameterizedMbaBinaryAst("+", t.numericLiteral(1), t.numericLiteral(2), prng);
    // Should be an MBA expression tree, not a plain numeric literal.
    expect(t.isNumericLiteral(expr)).toBe(false);
    expect(t.isBinaryExpression(expr)).toBe(true);
  });

  it("mode-0 no longer emits the tautological u|(u-1) >= u^(u-1) unsigned shape for string chunks", () => {
    const source = `const token = "my-super-secret-token-value-123456";`;
    const result = transformJavaScriptWithBlaShield(source, {
      intensity: "bankrupt",
      seed: "mode0-tautology-check",
      filename: "t.js",
    });

    const code = result.code;
    // Find the MBA identity invocation guarding string chunks:
    // imul(mInv, imul(m, seed ^ k) + imul(m2, seed & k) + c) + d === (seed + k) | 0
    const mbaGuardRegex =
      /imul\(0x[0-9a-f]+, imul\(0x[0-9a-f]+, [A-Za-z_$][A-Za-z0-9_$]* \^ 0x[0-9a-f]+\) \+ imul\(0x[0-9a-f]+, [A-Za-z_$][A-Za-z0-9_$]* & 0x[0-9a-f]+\) \+ 0x[0-9a-f]+\) \|| 0\) === \(\([A-Za-z_$][A-Za-z0-9_$]* \^ 0x[0-9a-f]+ \+ 0x[0-9a-f]+\) \|| 0\)/;
    expect(mbaGuardRegex.test(code)).toBe(true);

    // The old tautological unsigned-domain shape must NOT guard a string chunk.
    // It appears only in unrelated tarpit code (obligation-flooder _never guard).
    expect(code).not.toContain("u | (u - 1)) >>> 0) >= ((u ^");
  });

  it("transformed program reconstructs the original string at runtime", () => {
    const source = `const token = "my-super-secret-token-value-123456";`;
    const result = transformJavaScriptWithBlaShield(source, {
      intensity: "bankrupt",
      seed: "mode0-tautology-check",
      filename: "t.js",
    });

    const code = result.code;
    const validSeed = 0x9e3779b9 | 1;
    const instantiated = code.replace(/opaqueSeed/g, String(validSeed));
    // eslint-disable-next-line no-new-func
    const fn = new Function(
      `const opaqueSeed = ${validSeed}; ${instantiated.replace(/opaqueSeed/g, String(validSeed))}; return token;`,
    );
    expect(fn()).toBe("my-super-secret-token-value-123456");
  });
});
