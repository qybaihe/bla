import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { generateShadowBusinessLogic } from "../src/shields/deception/shadow-business-logic.js";

/**
 * The shadow business-logic decoys must look like logic that could have come
 * out either way. Their `verified`/`valid` predicates used to compare the low
 * three bits of an odd square against 1, and an odd square is always 1 mod 8 —
 * so the predicate was constant-true. A constant outcome is the same
 * fingerprint as a constant-false one: an analyzer proves it once and dismisses
 * the whole decoy family.
 *
 * These tests execute the emitted decoys over an input sweep and require both
 * outcomes to be observable.
 */

function loadFns(code: string): Record<string, (...args: unknown[]) => unknown> {
  const names = [...code.matchAll(/function\s+([A-Za-z_$][\w$]*)\s*\(/g)].map((m) => m[1]!);
  const body = `${code}\nreturn { ${names.map((n) => `${n}`).join(", ")} };`;
  // eslint-disable-next-line @typescript-eslint/no-implied-eval
  return new Function(body)() as Record<string, (...args: unknown[]) => unknown>;
}

function observe(
  fns: Record<string, (...args: unknown[]) => unknown>,
  field: "verified" | "valid",
): { sawTrue: boolean; sawFalse: boolean } {
  let sawTrue = false;
  let sawFalse = false;
  for (const fn of Object.values(fns)) {
    for (let epoch = 0; epoch < 64; epoch++) {
      for (const key of ["", "a", "license-key-1234", "ZZZZZZZZZZZZZZZZ", "x".repeat(31)]) {
        for (const args of [[key, epoch], [key, epoch, [1, 2, 3], 1]]) {
          let out: unknown;
          try {
            out = fn(...args);
          } catch {
            continue;
          }
          if (!out || typeof out !== "object") continue;
          const value = (out as Record<string, unknown>)[field];
          if (value === true) sawTrue = true;
          if (value === false) sawFalse = true;
        }
      }
    }
  }
  return { sawTrue, sawFalse };
}

describe("shadow business-logic decoy predicates vary with the input", () => {
  it("produces both verified outcomes for the Shamir quorum decoy", () => {
    const result = generateShadowBusinessLogic(new SeededPrng("variance-shamir"), "bankrupt");
    const shamir = result.shadowProceduresCreated.find((n) =>
      n.startsWith("verifyShamirEd25519LicenseQuorum_"),
    );
    expect(shamir).toBeDefined();
    const fns = loadFns(result.code);
    const observed = observe({ [shamir!]: fns[shamir!] }, "verified");
    expect(observed.sawTrue).toBe(true);
    expect(observed.sawFalse).toBe(true);
  });

  it("produces both valid outcomes for the wire-frame ratchet decoy", () => {
    const result = generateShadowBusinessLogic(new SeededPrng("variance-ratchet"), "bankrupt");
    const ratchet = result.shadowProceduresCreated.find((n) =>
      n.startsWith("decodeRatchetWireFrame_"),
    );
    expect(ratchet).toBeDefined();
    const fns = loadFns(result.code);
    const observed = observe({ [ratchet!]: fns[ratchet!] }, "valid");
    expect(observed.sawTrue).toBe(true);
    expect(observed.sawFalse).toBe(true);
  });
});
