import { describe, expect, it } from "vitest";
import { lintLaneIndependence, MAX_SCAN_CHARS } from "../src/engine/lane-independence-lint.js";

describe("lane-independence report reuse", () => {
  it("does not let a caller's edits reach a later report", () => {
    const source = "key[0]===1&&key[1]===2&&key[2]===3";
    const clean = structuredClone(lintLaneIndependence(source));
    expect(clean.looksLaneIndependent).toBe(true);
    for (let round = 0; round < 2; round++) {
      const report = lintLaneIndependence(source) as unknown as {
        looksLaneIndependent: boolean;
        findings: { summary: string }[];
      };
      report.looksLaneIndependent = false;
      report.findings[0]!.summary = "edited";
      report.findings.length = 0;
      expect(lintLaneIndependence(source)).toEqual(clean);
    }
  });

  it("lints chains nested deeper than a recursive walk survives", () => {
    expect(lintLaneIndependence(`a${".b".repeat(4000)}`).findings).toEqual([]);
    expect(lintLaneIndependence(`${"x&&".repeat(20000)}x;`).findings).toEqual([]);
  });

  it("answers by text, including for sources that share the scanned prefix", () => {
    const gate =
      "const ok = (key) => key.charCodeAt(0) === 65 && key.charCodeAt(1) === 66 && key.charCodeAt(2) === 67;";
    expect(lintLaneIndependence(gate).looksLaneIndependent).toBe(true);
    expect(lintLaneIndependence("const ok = 1;").looksLaneIndependent).toBe(false);
    expect(lintLaneIndependence(gate)).toEqual(lintLaneIndependence(`${gate}`));

    const long = `${" ".repeat(MAX_SCAN_CHARS)}1;`;
    expect(lintLaneIndependence(long).sourceChars).toBe(long.length);
    expect(lintLaneIndependence(`${long} 2;`).sourceChars).toBe(long.length + 3);
  });
});
