import { runInNewContext } from "node:vm";
import { parse } from "@babel/parser";
import _traverse from "@babel/traverse";
import * as t from "@babel/types";
import { describe, expect, it } from "vitest";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";

type UnwrapDefault<T> = T extends { readonly default: infer D } ? D : T;
const traverse = (
  typeof _traverse === "function" ? _traverse : (_traverse as { default: unknown }).default
) as UnwrapDefault<typeof _traverse>;

/**
 * Anti static de-blinding, ReClarity-class (i098/ReClarity).
 *
 * ReClarity detects BLA's JS by SHAPE, not by name, and its `fold-js.ts` only
 * collapses a decoy when it can prove a single answer for every value the
 * guard holds — which needs the guard key to be a statically resolvable value
 * (a top-level `const`/`var` bound once, or a literal). Its own docs
 * (`docs/techniques.md`, "BLA 3.6.1 weave") admit ONE residual it cannot fold:
 * a selector-pyramid (`const aN = flag ? a?.x : a?.y`) whose `flag` is a
 * RUNTIME value (a call parameter) — "no static proof is dead", so REA stays
 * at its `alias-selections` limit.
 *
 * The standalone tarpit block carries that shape, but it is an additive island
 * a shape-based de-blinder drops whole. This suite pins the hardening that
 * moves the residual INTO real customer function bodies, folded into the frame
 * seed they read, so it cannot be removed without removing customer code:
 *
 *  1. Behaviour is unchanged (the folded tail is always `undefined ?? 0 === 0`,
 *     an XOR identity on the frame seed).
 *  2. Every selector-pyramid branch key in the hardened output is a RUNTIME
 *     parameter binding — never a static const seed — so none is foldable.
 *  3. The frame-seed fold (`^ ((tail ?? 0) | 0)`) is present at protecting
 *     intensities and absent at `stealth` (intensity-gated).
 *  4. Output is reproducible for a given seed.
 */

const CUSTOMER_SOURCE = `function accumulate(n) {
  let acc = 0;
  for (let i = 0; i < n; i++) {
    acc = ((acc + i * 3) ^ 7) >>> 0;
  }
  return acc >>> 0;
}
module.exports = accumulate;`;

function executeCjs(source: string, arg: number): unknown {
  const module = { exports: undefined as unknown };
  const context = { module, exports: {}, Math, Number, String, Object, Array };
  runInNewContext(source, context, { timeout: 3500 });
  const exported = module.exports;
  if (typeof exported !== "function") throw new Error("expected function export");
  return (exported as (n: number) => unknown)(arg);
}

function harden(intensity: "stealth" | "balanced" | "maximum" | "bankrupt", seed = "alias-residual"): string {
  return transformJavaScriptWithBlaShield(CUSTOMER_SOURCE, {
    intensity,
    sourceType: "commonjs",
    seed,
  }).code;
}

/** `X ? M?.x : M?.y` — the selector-pyramid branch node. */
function isSelectorTernary(node: t.Node): node is t.ConditionalExpression {
  if (!t.isConditionalExpression(node)) return false;
  const okArm = (arm: t.Expression, prop: string): boolean =>
    t.isOptionalMemberExpression(arm) &&
    arm.optional === true &&
    t.isIdentifier(arm.property) &&
    arm.property.name === prop;
  return okArm(node.consequent, "x") && okArm(node.alternate, "y");
}

/** `L ^ ((ID ?? 0) | 0)` — the frame-seed fold of the woven residual tail. */
function isFrameSeedFold(node: t.Node): boolean {
  if (!t.isBinaryExpression(node, { operator: "^" })) return false;
  const r = node.right;
  if (!t.isBinaryExpression(r, { operator: "|" })) return false;
  if (!t.isNumericLiteral(r.right, { value: 0 })) return false;
  const l = r.left;
  return (
    t.isLogicalExpression(l, { operator: "??" }) &&
    t.isIdentifier(l.left) &&
    t.isNumericLiteral(l.right, { value: 0 })
  );
}

describe("anti static de-blinding: runtime-value-driven alias residual (ReClarity-class)", () => {
  it("keeps runtime behaviour byte-for-byte identical across intensities", () => {
    const inputs = [0, 1, 2, 5, 13, 64, 257];
    for (const intensity of ["stealth", "balanced", "maximum", "bankrupt"] as const) {
      const hardened = harden(intensity);
      for (const n of inputs) {
        expect(executeCjs(hardened, n), `n=${n} @${intensity}`).toBe(executeCjs(CUSTOMER_SOURCE, n));
      }
    }
  });

  it("drives every selector pyramid by a runtime PARAMETER, never a foldable const seed", () => {
    for (const intensity of ["balanced", "maximum", "bankrupt"] as const) {
      const ast = parse(harden(intensity), { sourceType: "unambiguous" });
      let selectorCount = 0;
      traverse(ast, {
        ConditionalExpression(path) {
          if (!isSelectorTernary(path.node)) return;
          selectorCount++;
          // The branch key must resolve to a function parameter binding. A
          // parameter is a runtime value, so fold-js has no static proof that
          // either arm is dead and must keep the whole chain.
          expect(t.isIdentifier(path.node.test), `${intensity}: selector key is an identifier`).toBe(true);
          const name = (path.node.test as t.Identifier).name;
          const binding = path.scope.getBinding(name);
          expect(binding?.kind, `${intensity}: selector key '${name}' must be a param binding`).toBe("param");
        },
      });
      // The depth-28 chain (bankrupt) plus others must actually be present.
      expect(selectorCount, `${intensity}: selector pyramids present`).toBeGreaterThanOrEqual(16);
    }
  });

  it("folds a runtime residual tail into the frame seed at protecting intensities, and not at stealth", () => {
    const depthExpect: Record<string, number> = { balanced: 12, maximum: 20, bankrupt: 28 };
    for (const intensity of ["balanced", "maximum", "bankrupt"] as const) {
      const ast = parse(harden(intensity), { sourceType: "unambiguous" });
      let foldCount = 0;
      const chainDepths: number[] = [];
      traverse(ast, {
        BinaryExpression(path) {
          if (!isFrameSeedFold(path.node)) return;
          foldCount++;
          // Walk the body that holds this fold and count its param-keyed chain.
          const fnPath = path.getFunctionParent();
          if (!fnPath) return;
          let depth = 0;
          fnPath.traverse({
            ConditionalExpression(inner) {
              if (isSelectorTernary(inner.node) && inner.getFunctionParent() === fnPath) depth++;
            },
          });
          chainDepths.push(depth);
        },
      });
      expect(foldCount, `${intensity}: frame-seed residual fold present`).toBeGreaterThanOrEqual(1);
      // At least one woven body carries the full intensity-scaled chain depth.
      expect(Math.max(...chainDepths), `${intensity}: chain depth`).toBeGreaterThanOrEqual(
        depthExpect[intensity]!,
      );
    }

    const stealthAst = parse(harden("stealth"), { sourceType: "unambiguous" });
    let stealthFolds = 0;
    traverse(stealthAst, {
      BinaryExpression(path) {
        if (isFrameSeedFold(path.node)) stealthFolds++;
      },
    });
    expect(stealthFolds, "stealth: residual fold is off").toBe(0);
  });

  it("is reproducible for a given seed", () => {
    expect(harden("bankrupt", "repro-seed")).toBe(harden("bankrupt", "repro-seed"));
  });
});
