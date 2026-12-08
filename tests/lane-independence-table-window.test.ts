import { describe, expect, it } from "vitest";
import { lintLaneIndependence } from "../src/engine/lane-independence-lint.js";

/**
 * The lint examines at most MAX_TABLES_EXAMINED tables and MAX_TABLE_USES_EXAMINED
 * uses. Those caps used to break the loops silently, so a footgun past table #256
 * returned `truncated: false` and looked like a clean file on a refuse gate.
 */

function sourceWithFootgunPastTableCap(): string {
  const lines = ['const key = "AAAA";'];
  for (let i = 0; i < 256; i += 1) {
    lines.push(`const t${i} = [1, 2, 3, 4];`);
  }
  // The 257th table carries the per-lane footgun.
  lines.push("const t256 = [65, 66, 67, 68];");
  lines.push("if (t256[0] === key.charCodeAt(0)) { void 0; }");
  return lines.join("\n");
}

describe("lane-independence table-examination window", () => {
  it("names the table cap instead of reporting a clean scan", () => {
    const report = lintLaneIndependence(sourceWithFootgunPastTableCap());

    expect(report.findings.some((f) => f.id === "lane-table-scan-truncated")).toBe(true);
    expect(report.truncated).toBe(true);
    // A truncation warning never turns into a footgun finding on its own.
    expect(report.looksLaneIndependent).toBe(false);
  });

  it("still finds a per-lane table inside the window", () => {
    const report = lintLaneIndependence(
      'const key = "AAAA";\nconst t = [65, 66, 67, 68];\nif (t[0] === key.charCodeAt(0)) {}',
    );

    expect(report.looksLaneIndependent).toBe(true);
    expect(report.findings.some((f) => f.id === "per-lane-byte-compare-array")).toBe(true);
  });
});
