import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverAndLintWasmSealXorKnownPlaintext } from "../src/engine/wasm-seal-xor-known-plaintext-lint.js";

/**
 * Discovery must not look clean when it did not lint every candidate.
 * AGENTS.md: a scan that stops at its bound has to stay visible, and an empty
 * finding list must never stand in for an inventory that was cut short.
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

function gapReport(
  reports: ReturnType<typeof discoverAndLintWasmSealXorKnownPlaintext>,
) {
  return reports.find((r) =>
    r.findings.some((f) => f.id === "wasm-seal-xor-discovery-truncated"),
  );
}

describe("wasm seal-XOR discovery honesty", () => {
  it("names the file-count cutoff instead of returning a clean-looking scan", () => {
    const dir = tempDir("bla-seal-xor-walk-");
    // MAX_WASM_FILES is 32. One extra file makes the walk hit its cap.
    for (let i = 0; i < 33; i += 1) {
      writeFileSync(join(dir, `m${i}.wasm`), WASM_HEADER);
    }

    const reports = discoverAndLintWasmSealXorKnownPlaintext(dir);
    const gap = gapReport(reports);

    expect(gap).toBeDefined();
    expect(gap!.shouldRefuseBankrupt).toBe(false);
    expect(gap!.oneLineAdvice).toMatch(/incomplete|cut-off/i);
  });

  it("names the depth cutoff", () => {
    const dir = tempDir("bla-seal-xor-depth-");
    let current = dir;
    // MAX_WALK_DEPTH is 6; place the module past that boundary.
    for (let i = 0; i < 8; i += 1) {
      current = join(current, `d${i}`);
      mkdirSync(current);
    }
    writeFileSync(join(current, "deep.wasm"), WASM_HEADER);

    const reports = discoverAndLintWasmSealXorKnownPlaintext(dir);
    expect(gapReport(reports)).toBeDefined();
  });
});
