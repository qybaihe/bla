import { closeSync, ftruncateSync, mkdirSync, mkdtempSync, openSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { registerBlaOutput } from "../src/core/output-registry.js";
import type { WasmXorMaskSidecarReport } from "../src/engine/wasm-xor-mask-sidecar-lint.js";
import { discoverAndLintWasmXorMaskSidecars } from "../src/engine/wasm-xor-mask-sidecar-lint.js";

/**
 * Discovery must not look clean when it did not lint every candidate.
 * AGENTS.md: a scan that stops at its bound has to stay visible, and an empty
 * finding list must never stand in for an inventory that was cut short — the
 * sibling seal-XOR lint already names its cut-offs.
 */

const WASM_HEADER = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** Sparse 64 MiB module: past the 32 MiB scan window, no disk cost. */
function oversizedWasm(dir: string, name: string): string {
  const path = join(dir, name);
  const fd = openSync(path, "w");
  try {
    ftruncateSync(fd, 64 * 1024 * 1024);
  } finally {
    closeSync(fd);
  }
  return path;
}

function gapReport(reports: readonly WasmXorMaskSidecarReport[]) {
  return reports.find((r) =>
    r.findings.some((f) => f.id === "wasm-xor-mask-discovery-truncated"),
  );
}

describe("wasm XOR-mask discovery honesty", () => {
  it("names an oversized module instead of dropping it from the inventory", () => {
    const dir = tempDir("bla-xor-mask-size-");
    writeFileSync(join(dir, "small.wasm"), WASM_HEADER);
    oversizedWasm(dir, "big.wasm");

    const reports = discoverAndLintWasmXorMaskSidecars(dir);
    const gap = gapReport(reports);

    expect(gap).toBeDefined();
    expect(gap!.shouldRefuseBankrupt).toBe(false);
    expect(gap!.findings[0]!.evidence).toMatch(/big\.wasm/);
    expect(gap!.oneLineAdvice).toMatch(/incomplete|cut-off/i);
  });

  it("names the file-count cutoff", () => {
    const dir = tempDir("bla-xor-mask-walk-");
    // MAX_WASM_FILES is 32. One extra file makes the walk hit its cap.
    for (let i = 0; i < 33; i += 1) {
      writeFileSync(join(dir, `m${i}.wasm`), WASM_HEADER);
    }

    const reports = discoverAndLintWasmXorMaskSidecars(dir);
    expect(gapReport(reports)).toBeDefined();
  });

  it("names the depth cutoff", () => {
    const dir = tempDir("bla-xor-mask-depth-");
    let current = dir;
    // MAX_WALK_DEPTH is 6; place the module past that boundary.
    for (let i = 0; i < 8; i += 1) {
      current = join(current, `d${i}`);
      mkdirSync(current);
    }
    writeFileSync(join(current, "deep.wasm"), WASM_HEADER);

    const reports = discoverAndLintWasmXorMaskSidecars(dir);
    expect(gapReport(reports)).toBeDefined();
  });

  it("says nothing extra when every module was linted", () => {
    const dir = tempDir("bla-xor-mask-clean-");
    writeFileSync(join(dir, "small.wasm"), WASM_HEADER);

    const reports = discoverAndLintWasmXorMaskSidecars(dir);
    expect(gapReport(reports)).toBeUndefined();
  });

  it("does not blame BLA's own hardened outputs outside .bla-hardened for a cutoff", () => {
    const dir = tempDir("bla-xor-mask-bla-out-");
    const outDir = join(dir, "hardened-out");
    mkdirSync(outDir);
    writeFileSync(join(dir, "small.wasm"), WASM_HEADER);
    // A hardened WASM module routinely exceeds 32 MiB, and a custom output
    // directory is not skipped by name — only by the output registry.
    registerBlaOutput(oversizedWasm(outDir, "app.wasm"));
    for (let i = 0; i < 33; i += 1) {
      const hardened = join(outDir, `chunk${i}.wasm`);
      writeFileSync(hardened, WASM_HEADER);
      registerBlaOutput(hardened);
    }

    const reports = discoverAndLintWasmXorMaskSidecars(dir);
    expect(gapReport(reports)).toBeUndefined();
  });
});
