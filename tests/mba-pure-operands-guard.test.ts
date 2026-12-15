import { describe, expect, it } from "vitest";
import * as t from "@babel/types";
import { SeededPrng } from "../src/core/prng.js";
import {
  buildParameterizedMbaBinaryAst,
  formatCParameterizedMbaExpr,
} from "../src/shields/tarpit/mba-substitutions.js";

// SF-14: MBA duplicates each operand textually. Impure operands (calls,
// updates, assignments, sequences) must be refused instead of silently
// evaluated twice; pure identifiers/literals keep working.
describe("MBA pure-operand guard", () => {
  it("refuses impure AST operands", () => {
    const prng = new SeededPrng("mba-seed");
    const call = t.callExpression(t.identifier("readValue"), []);
    expect(() => buildParameterizedMbaBinaryAst("+", call, t.numericLiteral(1), prng))
      .toThrow(/pure|duplicat/i);
    const inc = t.updateExpression("++", t.identifier("n"), false);
    expect(() => buildParameterizedMbaBinaryAst("+", t.numericLiteral(1), inc, prng))
      .toThrow(/pure|duplicat/i);
  });

  it("accepts pure identifiers and literals", () => {
    const prng = new SeededPrng("mba-seed");
    expect(() =>
      buildParameterizedMbaBinaryAst("+", t.identifier("a"), t.numericLiteral(3), prng),
    ).not.toThrow();
  });

  it("refuses impure C expressions", () => {
    const prng = new SeededPrng("mba-seed");
    expect(() => formatCParameterizedMbaExpr("+", "next()", "1", prng)).toThrow(/pure|duplicat/i);
    expect(() => formatCParameterizedMbaExpr("+", "seed", "0x10u", prng)).not.toThrow();
  });
});
