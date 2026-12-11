import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverAndLintJsAesUnwrap } from "../src/engine/js-aes-unwrap-lint.js";
import { discoverAndLintJsWasmHydrateDump } from "../src/engine/js-wasm-hydrate-dump-lint.js";
import { discoverAndLintPanelDerive } from "../src/engine/panel-derive-abi-lint.js";
import { discoverAndLintWasmParamCarriers } from "../src/engine/wasm-param-carrier-lint.js";
import { scanPackagingGates } from "../src/engine/packaging-gates.js";

/**
 * The four refuse gates used a hand-rolled walk that returned at its file or
 * depth cap without saying so, so `bla lint` read an unfinished inventory as a
 * clean one (the peer gates already name their cut-offs).
 */
interface WalkReport {
  readonly findings: ReadonlyArray<{ readonly id: string; readonly severity: string }>;
  readonly truncated?: boolean;
  readonly shouldRefuseBankrupt: boolean;
}

const tempDirs: string[] = [];
function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-walk-truncation-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function writeJsTree(dir: string, count: number, extension = "js"): void {
  for (let i = 0; i < count; i++) {
    writeFileSync(
      join(dir, `src${String(i).padStart(2, "0")}.${extension}`),
      extension === "wasm"
        ? Buffer.from([0x00, 0x61, 0x73, 0x6d, i, 0x00, 0x00, 0x00])
        : `module.exports = ${i};\n`,
    );
  }
}

function expectWalkCutoff(reports: readonly WalkReport[], id: string): void {
  const windowed = reports.filter((r) => r.findings.some((f) => f.id === id));
  expect(windowed.length).toBeGreaterThan(0);
  expect(windowed[0]!.findings[0]!.severity).toBe("warning");
  expect(windowed[0]!.truncated).toBe(true);
  expect(windowed[0]!.shouldRefuseBankrupt).toBe(false);
}

describe("lint walk-cutoff honesty for the JS/WASM refuse gates", () => {
  it("names the js-aes walk cutoff instead of reporting a clean inventory", () => {
    const dir = createTempDir();
    writeJsTree(dir, 70); // cap is 48
    expectWalkCutoff(discoverAndLintJsAesUnwrap(dir), "js-aes-walk-truncated");
  });

  it("names the js-wasm-hydrate-dump walk cutoff", () => {
    const dir = createTempDir();
    writeJsTree(dir, 70); // cap is 48
    expectWalkCutoff(discoverAndLintJsWasmHydrateDump(dir), "js-wasm-hydrate-dump-walk-truncated");
  });

  it("names the panel-derive walk cutoff", () => {
    const dir = createTempDir();
    writeJsTree(dir, 70); // cap is 64
    expectWalkCutoff(discoverAndLintPanelDerive(dir), "panel-derive-walk-truncated");
  });

  it("names the wasm-param-carrier walk cutoff", () => {
    const dir = createTempDir();
    writeJsTree(dir, 34, "wasm"); // cap is 32
    expectWalkCutoff(discoverAndLintWasmParamCarriers(dir), "clear-wasm-walk-truncated");
  });

  it("stays quiet when the whole inventory fits in the walk", () => {
    const dir = createTempDir();
    writeFileSync(join(dir, "app.js"), "module.exports = 1;\n");
    writeFileSync(join(dir, "mod.wasm"), Buffer.from([0x00, 0x61, 0x73, 0x6d, 1, 0x00, 0x00, 0x00]));

    const reports: readonly WalkReport[] = [
      ...discoverAndLintJsAesUnwrap(dir),
      ...discoverAndLintJsWasmHydrateDump(dir),
      ...discoverAndLintPanelDerive(dir),
      ...discoverAndLintWasmParamCarriers(dir),
    ];
    expect(reports.some((r) => r.findings.some((f) => f.id.includes("walk-truncated")))).toBe(false);
    expect(reports.every((r) => r.truncated !== true)).toBe(true);
  });
});

describe("packaging-gate coverage after a truncated walk", () => {
  it("marks the gate truncated without refusing the harden", () => {
    const dir = createTempDir();
    writeJsTree(dir, 70);

    const report = scanPackagingGates({ directory: dir, intensity: "bankrupt" });
    expect(
      report.findings.some((f) => (f.evidence ?? []).some((e) => e.id === "js-aes-walk-truncated")),
    ).toBe(true);
    expect(report.shouldRefuseBankrupt).toBe(false);
    expect(report.coverage.find((c) => c.gate === "js-aes-unwrap")?.truncated).toBe(true);
  });

  it("keeps coverage clean when the tree fits", () => {
    const dir = createTempDir();
    writeFileSync(join(dir, "app.js"), "module.exports = 1;\n");

    const report = scanPackagingGates({ directory: dir, intensity: "bankrupt" });
    expect(
      report.findings.some((f) =>
        (f.evidence ?? []).some((e) => String(e.id).includes("walk-truncated")),
      ),
    ).toBe(false);
    expect(report.coverage.every((c) => c.truncated === false)).toBe(true);
  });
});
