import { describe, expect, it, vi } from "vitest";
import { mkdtempSync, writeFileSync, rmSync, symlinkSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

/**
 * Discovery `lstat`s a matrix, then reads it. The read must go through the
 * bounded, no-follow reader so a matrix swapped for another file between the
 * `lstat` and the open is refused instead of parsed.
 */
let swapPath = "";
let swapSource = "";
let armed = false;

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return {
    ...actual,
    openSync: (...args: Parameters<typeof actual.openSync>) => {
      if (armed && String(args[0]) === swapPath) {
        armed = false;
        actual.renameSync(swapSource, swapPath);
      }
      return actual.openSync(...args);
    },
  };
});

import {
  buildInterleavedCoverageMatrix,
  discoverAndLintIntegrityCoverage,
} from "../src/engine/integrity-coverage.js";

const MATRIX = JSON.stringify(
  buildInterleavedCoverageMatrix({
    fileNodes: ["a.cjs"],
    checkerHosts: ["a.cjs"],
    expectedSha256: { "a.cjs": "0".repeat(64) },
  }),
);

const SWAPPED_MATRIX = JSON.stringify(
  buildInterleavedCoverageMatrix({
    fileNodes: ["b.cjs"],
    checkerHosts: ["b.cjs"],
    expectedSha256: { "b.cjs": "1".repeat(64) },
  }),
);

function withScratch(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "bla-coverage-read-"));
  try {
    fn(dir);
  } finally {
    armed = false;
    rmSync(dir, { recursive: true, force: true });
  }
}

function canSymlink(): boolean {
  const probe = mkdtempSync(join(tmpdir(), "bla-symlink-probe-"));
  try {
    const target = join(probe, "target.txt");
    writeFileSync(target, "x", "utf8");
    symlinkSync(target, join(probe, "link.txt"), "file");
    return true;
  } catch {
    return false;
  } finally {
    rmSync(probe, { recursive: true, force: true });
  }
}

describe("integrity coverage matrix discovery stays inside the tree", () => {
  it("discovers a regular colocated matrix", () => {
    withScratch((dir) => {
      writeFileSync(join(dir, "integrity-coverage.json"), MATRIX, "utf8");
      const found = discoverAndLintIntegrityCoverage(dir);
      expect(found).toHaveLength(1);
      expect(found[0]!.path).toBe(join(dir, "integrity-coverage.json"));
    });
  });

  it("does not read a symlinked matrix that points outside the tree", () => {
    if (!canSymlink()) {
      return; // Windows without symlink privilege — skip.
    }
    withScratch((dir) => {
      const outside = mkdtempSync(join(tmpdir(), "bla-coverage-outside-"));
      try {
        const target = join(outside, "integrity-coverage.json");
        writeFileSync(target, MATRIX, "utf8");
        symlinkSync(target, join(dir, "integrity-coverage.json"), "file");
        expect(discoverAndLintIntegrityCoverage(dir)).toHaveLength(0);
      } finally {
        rmSync(outside, { recursive: true, force: true });
      }
    });
  });

  it("refuses a matrix past the read cap instead of parsing it", () => {
    withScratch((dir) => {
      writeFileSync(join(dir, "integrity-coverage.json"), Buffer.alloc(8 * 1024 * 1024 + 1, 0x20));
      const found = discoverAndLintIntegrityCoverage(dir);
      expect(found).toHaveLength(1);
      expect(found[0]!.parseError).toBe("matrix-too-large");
      expect(found[0]!.ok).toBe(false);
    });
  });

  it("refuses a matrix swapped for another file between lstat and open", () => {
    withScratch((dir) => {
      const matrixPath = join(dir, "integrity-coverage.json");
      writeFileSync(matrixPath, MATRIX, "utf8");
      const replacement = join(dir, "replacement.json");
      writeFileSync(replacement, SWAPPED_MATRIX, "utf8");
      swapPath = matrixPath;
      swapSource = replacement;
      armed = true;

      const found = discoverAndLintIntegrityCoverage(dir);

      expect(armed).toBe(false); // the swap ran before the open
      expect(found).toHaveLength(1);
      expect(found[0]!.ok).toBe(false);
      expect(found[0]!.parseError).toBe("matrix-not-regular");
      expect(found[0]!.matrix).toBeNull();
      // Neither the checked matrix nor the swapped one is trusted.
      expect(JSON.stringify(found[0])).not.toContain("b.cjs");
    });
  });

  it("reports an unreadable matrix as a gap instead of throwing EACCES", () => {
    if (process.platform === "win32" || process.getuid?.() === 0) {
      return; // Windows and root ignore mode-000 read denial.
    }
    withScratch((dir) => {
      const matrixPath = join(dir, "integrity-coverage.json");
      writeFileSync(matrixPath, MATRIX, "utf8");
      chmodSync(matrixPath, 0o000);
      const gaps: string[] = [];
      try {
        const found = discoverAndLintIntegrityCoverage(dir, {
          onUnreadableDirectory: (p) => gaps.push(p),
        });
        expect(found).toHaveLength(0);
        expect(gaps).toEqual([matrixPath]);
      } finally {
        chmodSync(matrixPath, 0o600);
      }
    });
  });
});
