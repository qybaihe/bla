import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { auditTarget } from "../src/engine/auditor.js";
import { protectPythonSource } from "../src/shields/formats/python.js";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempFile(name: string, content: string): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-auditor-shielded-"));
  dirs.push(dir);
  const path = join(dir, name);
  writeFileSync(path, content, "utf8");
  return path;
}

describe("auditor shielded classification requires real shield composition", () => {
  it("does not mark plain Python with (seed, depth) defs and CANARY_TOKENS as protected", () => {
    const source = [
      "CANARY_TOKENS = (",
      "    'x',",
      ")",
      "def helper_a1b2(seed: int = 0, depth: int = 0):",
      "    return seed + depth",
      "def helper_b2c3(seed: int = 0, depth: int = 0):",
      "    return seed ^ depth",
      "def helper_c3d4(seed: int = 0, depth: int = 0):",
      "    return seed - depth",
      "def helper_d4e5(seed: int = 0, depth: int = 0):",
      "    return seed | depth",
      "",
      "def customer_logic():",
      "    return 1",
      "",
    ].join("\n");
    const audit = auditTarget(tempFile("app.py", source));
    expect(audit.protectionStatus).toBe("UNPROTECTED");
    expect(audit.reaSimulation.triggeredResourceLimits).toEqual([]);
    expect(audit.reaSimulation.decoyFunctionsDetectedAsReal).toBe(0);
    expect(audit.agentEstimates[0]!.outcomeVerdict).toBe("TRIVIAL_CLONE");
  });

  it("still marks a real protectPythonSource output as protected", () => {
    const protectedCode = protectPythonSource("def customer(x):\n    return x + 1\n", {
      intensity: "balanced",
      seed: "auditor-real-py",
    }).code;
    const audit = auditTarget(tempFile("real.py", protectedCode));
    expect(audit.protectionStatus).toBe("BLA_PROTECTED");
    expect(audit.reaSimulation.triggeredResourceLimits).toContain(
      "python-marshal-code-graph-tarpit",
    );
    expect(audit.agentEstimates[0]!.outcomeVerdict).not.toBe("TRIVIAL_CLONE");
  });

  it("does not select the shielded cost model for a plain JS single-trigger file", () => {
    // Nine optional-chain selections trip the `alias-selections` limit without
    // any decoy/chaff composition — the report must not claim HIGH_FRICTION.
    const ternaries = Array.from(
      { length: 9 },
      (_, i) => `export const v${i} = (o?.a ? o?.b : o?.c);`,
    ).join("\n");
    const source = `const o = { a: 1, b: 2, c: 3 };\n${ternaries}\n`;
    const audit = auditTarget(tempFile("plain.js", source));
    expect(audit.protectionStatus).toBe("UNPROTECTED");
    expect(audit.agentEstimates[0]!.outcomeVerdict).toBe("TRIVIAL_CLONE");
    expect(audit.agentEstimates[0]!.estimatedCostUsd).toBeLessThan(1);
  });

  it("does not select the shielded cost model from decoy-shaped function names alone", () => {
    const fns = Array.from(
      { length: 6 },
      (_, i) => `function helper_000${i}(a) { const b = a + ${i}; return b * 2; }`,
    ).join("\n");
    const source = `${fns}\nexport const run = (x) => helper_0001(x);\n`;
    const audit = auditTarget(tempFile("names.js", source));
    expect(audit.protectionStatus).not.toBe("BLA_PROTECTED");
    expect(audit.agentEstimates[0]!.outcomeVerdict).toBe("TRIVIAL_CLONE");
  });
});
