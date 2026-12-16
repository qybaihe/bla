import { describe, expect, it } from "vitest";
import { lintLaneIndependence } from "../src/engine/lane-independence-lint.js";

// SF-18 (lane part): an indexed compare through computed access
// (`key["charCodeAt"](0) === 65`) is the same per-lane oracle; the same
// words in a comment are not code.
describe("lane-independence computed access", () => {
  it("flags computed charCodeAt chain on a secret value", () => {
    const src = [
      'if (key["charCodeAt"](0) === 65 && key["charCodeAt"](1) === 66 && key["charCodeAt"](2) === 67) {',
      "  unlock();",
      "}",
      "",
    ].join("\n");
    const report = lintLaneIndependence(src);
    expect(report.looksLaneIndependent).toBe(true);
  });

  it("does not flag lane words that only appear in a comment", () => {
    const src = "// key.charCodeAt(0) === 65 && key.charCodeAt(1) === 66 && key.charCodeAt(2) === 67\nconst x = 1;\n";
    const report = lintLaneIndependence(src);
    expect(report.looksLaneIndependent).toBe(false);
  });
});
