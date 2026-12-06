import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverAndLintPlaintextSecrets } from "../src/engine/plaintext-secret-lint.js";
import { discoverAndLintLaneIndependence, MAX_JS_FILES } from "../src/engine/lane-independence-lint.js";

const tempDirs: string[] = [];
function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-discovery-window-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("lint discovery scan-window honesty", () => {
  it("names the plaintext-secret walk window instead of reporting a clean inventory", () => {
    const dir = createTempDir();
    // The plaintext discovery walk caps at 48 candidates; 60 tiny sources push
    // past the cap so the report has to say the inventory is incomplete.
    for (let i = 0; i < 60; i++) {
      writeFileSync(join(dir, `src${String(i).padStart(2, "0")}.js`), `module.exports = ${i};\n`, "utf8");
    }

    const reports = discoverAndLintPlaintextSecrets(dir, { scanAllFiles: true });
    const windowed = reports.filter((r) =>
      r.findings.some((f) => f.id === "plaintext-walk-truncated"),
    );

    expect(windowed.length).toBeGreaterThan(0);
    expect(windowed[0]!.findings[0]!.severity).toBe("warning");
    expect(windowed[0]!.shouldRefuseBankrupt).toBe(false);
  });

  it("names the lane-independence walk window instead of reporting a clean inventory", () => {
    const dir = createTempDir();
    for (let i = 0; i < MAX_JS_FILES + 2; i++) {
      writeFileSync(join(dir, `gate${String(i).padStart(2, "0")}.js`), `module.exports = ${i};\n`, "utf8");
    }

    const reports = discoverAndLintLaneIndependence(dir);
    const windowed = reports.filter((r) =>
      r.findings.some((f) => f.id === "lane-walk-truncated"),
    );

    expect(windowed.length).toBeGreaterThan(0);
    expect(windowed[0]!.truncated).toBe(true);
    expect(windowed[0]!.looksLaneIndependent).toBe(false);
  });

  it("stays quiet when the whole inventory fits in the window", () => {
    const dir = createTempDir();
    writeFileSync(join(dir, "app.js"), "module.exports = 1;\n", "utf8");

    expect(
      discoverAndLintPlaintextSecrets(dir, { scanAllFiles: true }).some((r) =>
        r.findings.some((f) => f.id === "plaintext-walk-truncated"),
      ),
    ).toBe(false);
    expect(
      discoverAndLintLaneIndependence(dir).some((r) =>
        r.findings.some((f) => f.id === "lane-walk-truncated"),
      ),
    ).toBe(false);
  });
});
