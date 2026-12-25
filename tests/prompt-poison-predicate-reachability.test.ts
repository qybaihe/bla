import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { generatePromptCompletionPoison } from "../src/shields/deception/prompt-completion-poison.js";

function loadFns(code: string): Record<string, (...args: unknown[]) => unknown> {
  const names = [...code.matchAll(/function\s+([A-Za-z_$][\w$]*)\s*\(/g)].map((m) => m[1]!);
  const body = `${code}\nreturn { ${names.map((n) => `${n}`).join(", ")} };`;
  // eslint-disable-next-line @typescript-eslint/no-implied-eval
  return new Function(body)() as Record<string, (...args: unknown[]) => unknown>;
}

/**
 * `validResidue = 1` was a hardcoded literal while the comment called it
 * seed-derived, and because `n = length | 1` is always odd, `(n*n) & 7 === 1`
 * is constant true for every input. A constant-verdict predicate is a fixed
 * fingerprint, so `valid` must vary with the input and the varying term must
 * come from the seed.
 */
describe("prompt-completion-poison predicate", () => {
  it("can return valid true and valid false", () => {
    const res = generatePromptCompletionPoison(new SeededPrng("pred-vary"), "bankrupt");
    const fns = loadFns(res.code);
    let sawTrue = false;
    let sawFalse = false;
    for (const fn of Object.values(fns)) {
      for (let len = 0; len < 64; len++) {
        const out = fn("x".repeat(len)) as Record<string, unknown>;
        if (out.valid === true) sawTrue = true;
        if (out.valid === false) sawFalse = true;
      }
    }
    expect(sawTrue).toBe(true);
    expect(sawFalse).toBe(true);
  });

  it("derives the varying predicate term from the seed", () => {
    const bitsFor = (seed: string): string[] => {
      const res = generatePromptCompletionPoison(new SeededPrng(seed), "bankrupt");
      return [...res.code.matchAll(/& 1\) === ([01])/g)].map((m) => m[1]!);
    };
    expect(bitsFor("pred-seed-alpha")).not.toEqual(bitsFor("pred-seed-beta"));
  });
});
