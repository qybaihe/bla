import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  scanPackagingGates,
  type PackagingGateId,
} from "../src/engine/packaging-gates.js";

/**
 * `bla lint --json` is a CI input, and `gateCounts` only says how many findings
 * each gate produced. A caller cannot tell "this gate examined the tree and
 * found nothing" from "this gate stopped early" without parsing every gate's
 * private report shape or the human advice string.
 */

const ALL_GATES: readonly PackagingGateId[] = [
  "seal-commitment",
  "wasm-param-carrier",
  "js-aes-unwrap",
  "js-wasm-hydrate-dump",
  "wasm-xor-mask-sidecar",
  "wasm-seal-xor-known-plaintext",
  "lane-independence",
  "panel-derive",
  "plaintext-secret",
  "integrity-coverage",
  "bind-scope",
  "release-hygiene",
];

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("packaging-gate coverage block", () => {
  it("reports one entry per gate that ran, none truncated on a plain tree", () => {
    const root = tempDir("bla-gate-coverage-clean-");
    writeFileSync(join(root, "app.js"), "'use strict';\nmodule.exports = { run: () => 1 };\n");

    const report = scanPackagingGates({ directory: root, intensity: "bankrupt" });

    expect(report.coverage.map((entry) => entry.gate)).toEqual(ALL_GATES);
    expect(report.coverage.every((entry) => entry.truncated === false)).toBe(true);
  });

  it("marks the gate whose walk stopped early", () => {
    const root = tempDir("bla-gate-coverage-deep-");
    // Nine directory levels: release-hygiene stops at eight and says so.
    const deep = join(root, "a/b/c/d/e/f/g/h/i");
    mkdirSync(deep, { recursive: true });
    writeFileSync(join(deep, ".env"), "API_TOKEN=super-secret-value\n");

    const report = scanPackagingGates({ directory: root, intensity: "bankrupt" });
    const hygiene = report.coverage.find((entry) => entry.gate === "release-hygiene");

    expect(hygiene?.truncated).toBe(true);
  });

  it("marks plaintext-secret coverage truncated for an oversized input file", () => {
    const root = tempDir("bla-gate-coverage-oversized-");
    // One byte past the plaintext-secret read ceiling: the lint emits
    // `plaintext-input-oversized` and never inspected the file, so the gate
    // coverage must not read as a complete clean scan.
    writeFileSync(
      join(root, "license.js"),
      Buffer.alloc(8 * 1024 * 1024 + 1, 0x61),
    );

    const report = scanPackagingGates({ directory: root, intensity: "bankrupt" });
    const plaintext = report.coverage.find((entry) => entry.gate === "plaintext-secret");

    expect(plaintext?.truncated).toBe(true);
  }, 120000);

  it("omits the protect-time gates when they are not requested", () => {
    const root = tempDir("bla-gate-coverage-noprotect-");
    writeFileSync(join(root, "app.js"), "module.exports = 1;\n");

    const report = scanPackagingGates({
      directory: root,
      intensity: "bankrupt",
      includeProtectTimeGates: false,
    });
    const gates = report.coverage.map((entry) => entry.gate);

    expect(gates).not.toContain("lane-independence");
    expect(gates).not.toContain("panel-derive");
    expect(gates).toContain("seal-commitment");
  });
});