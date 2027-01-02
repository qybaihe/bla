import { spawnSync } from "node:child_process";
import { Script } from "node:vm";
import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { generateChaffPayloads } from "../src/shields/chaff/chaff-generator.js";
import {
  generateJsTarpitAndBudgetBreaker,
  generatePythonTarpit,
} from "../src/shields/tarpit/tarpit-generator.js";
import type { ProtectionIntensity } from "../src/core/types.js";

const chaff = generateChaffPayloads(new SeededPrng("tarpit-chaff"), "bankrupt");

const JS_DECOY_COUNTS: ReadonlyArray<readonly [ProtectionIntensity, number]> = [
  ["stealth", 6],
  ["balanced", 14],
  ["maximum", 24],
  ["bankrupt", 36],
];

const PYTHON_DECOY_COUNTS: ReadonlyArray<readonly [ProtectionIntensity, number]> = [
  ["stealth", 5],
  ["balanced", 10],
  ["maximum", 18],
  ["bankrupt", 18],
];

describe("tarpit generator suite (JS)", () => {
  it("scales decoy function counts with intensity (plus alias/budget/anchor)", () => {
    for (const [intensity, decoys] of JS_DECOY_COUNTS) {
      const result = generateJsTarpitAndBudgetBreaker(
        new SeededPrng(`js-tarpit-${intensity}`),
        intensity,
        chaff,
      );
      expect(result.decoyFunctionNames, `intensity ${intensity}`).toHaveLength(
        decoys + 3,
      );
      expect(new Set(result.decoyFunctionNames).size).toBe(decoys + 3);
      expect(result.crossReferenceEdges).toBeGreaterThanOrEqual(4 * decoys);
    }
  });

  it("emits syntactically valid JavaScript (compiles without executing)", () => {
    for (const intensity of ["stealth", "bankrupt"] as const) {
      const result = generateJsTarpitAndBudgetBreaker(
        new SeededPrng(`js-parse-${intensity}`),
        intensity,
        chaff,
      );
      expect(() => new Script(result.code), intensity).not.toThrow();
    }
  });

  it("reports the five documented semantic budget triggers", () => {
    const result = generateJsTarpitAndBudgetBreaker(
      new SeededPrng("js-triggers"),
      "balanced",
      chaff,
    );
    expect(result.semanticBudgetTriggers).toEqual([
      "alias-selections",
      "primitive-candidates",
      "primitive-bytes",
      "getter-expansion",
      "returned-reference-widening",
    ]);
  });

  it("gives the JS opaque state at least 28 bits of seed entropy", () => {
    const result = generateJsTarpitAndBudgetBreaker(
      new SeededPrng("js-seed-width"),
      "balanced",
      chaff,
    );
    const state = /const\s+[A-Za-z_$][\w$]*\s*=\s*0x([0-9a-fA-F]+)\s*\|\s*1;/.exec(result.code);
    expect(state, "expected the tarpit state declaration").not.toBeNull();
    // Matches recommendOpaqueSeedBinding().minEntropyBits (28).
    expect(state![1]!.length).toBeGreaterThanOrEqual(7);
    // The widened constant still runs as a valid script.
    expect(() => new Script(result.code)).not.toThrow();
  });

  it("embeds chaff raw texts and stays deterministic per seed", () => {
    const a = generateJsTarpitAndBudgetBreaker(new SeededPrng("js-det"), "balanced", chaff);
    const b = generateJsTarpitAndBudgetBreaker(new SeededPrng("js-det"), "balanced", chaff);
    expect(a.code).toBe(b.code);
    expect(a.code).toContain(chaff[0]!.rawText);
    expect(a.code).not.toMatch(/\$00_AAA|BLA-SHIELD/i);
  });
});

describe("tarpit generator suite (Python)", () => {
  it("escapes a chaff payload that would break the docstring literal", () => {
    const poisoned = chaff.map((payload, index) =>
      index === 0
        ? { ...payload, rawText: 'ends with """ and a trailing backslash \\' }
        : payload,
    );
    const result = generatePythonTarpit(
      new SeededPrng("py-tarpit-docstring"),
      "stealth",
      poisoned,
    );
    // The raw triple quote must not survive: it would terminate the literal and
    // leave the rest of the payload as Python code.
    expect(result.code).not.toContain('ends with """ and');
    expect(result.code).toContain('\\"\\"\\"');
  });

  it("emits warm-init, shared slot, and state var names without BLA markers", () => {
    for (const [intensity, decoys] of PYTHON_DECOY_COUNTS) {
      const result = generatePythonTarpit(
        new SeededPrng(`py-tarpit-${intensity}`),
        intensity,
        chaff,
      );
      expect(result.decoyFunctionNames, `intensity ${intensity}`).toHaveLength(
        decoys + 1,
      );
      expect(result.sharedSlotName).toBeTruthy();
      expect(result.stateVarName).toBeTruthy();
      expect(result.warmInitName).toBeTruthy();
      expect(result.code).toContain(`def ${result.warmInitName}(`);
      expect(result.code).toContain(`${result.warmInitName}(`);
      expect(result.code).not.toMatch(/_bla|\$00_AAA|BLA-SHIELD/i);
      expect(result.semanticBudgetTriggers).toEqual([
        "python-marshal-code-graph-tarpit",
      ]);
    }
  });

  it("gives the Python opaque state at least 28 bits of seed entropy", () => {
    const result = generatePythonTarpit(
      new SeededPrng("py-seed-width"),
      "balanced",
      chaff,
    );
    const state = new RegExp(`^${result.stateVarName} = 0x([0-9a-fA-F]+) \\| 1$`, "m").exec(
      result.code,
    );
    expect(state, "expected the Python tarpit state declaration").not.toBeNull();
    // Matches recommendOpaqueSeedBinding().minEntropyBits (28).
    expect(state![1]!.length).toBeGreaterThanOrEqual(7);
  });

  it("emits syntactically valid Python when an interpreter is available", () => {
    const python =
      spawnSync("python3", ["--version"], { encoding: "utf8" }).status === 0
        ? "python3"
        : spawnSync("python", ["--version"], { encoding: "utf8" }).status === 0
          ? "python"
          : null;
    if (python === null) return; // No interpreter in this environment — compile check skipped.
    const result = generatePythonTarpit(
      new SeededPrng("py-parse"),
      "balanced",
      chaff,
    );
    const probe = spawnSync(
      python,
      ["-c", `import sys; compile(sys.stdin.read(), "tarpit.py", "exec")`],
      { encoding: "utf8", input: result.code },
    );
    expect(probe.status, probe.stderr).toBe(0);
  });
});
