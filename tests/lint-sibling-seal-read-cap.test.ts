import { mkdtempSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverAndLintPanelDerive } from "../src/engine/panel-derive-abi-lint.js";
import { lintWasmSealXorKnownPlaintextBuffer } from "../src/engine/wasm-seal-xor-known-plaintext-lint.js";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function oversizedSeal(dir: string): string {
  const sealPath = join(dir, "seal.json");
  writeFileSync(sealPath, "{}");
  truncateSync(sealPath, 40 * 1024 * 1024);
  return sealPath;
}

describe("bounded sibling seal reads", () => {
  it("does not read an oversized sibling seal.json in the panel-derive gate", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-panel-seal-cap-"));
    dirs.push(dir);
    oversizedSeal(dir);
    writeFileSync(join(dir, "main.js"), "export const x = 1;\n");

    const reports = discoverAndLintPanelDerive(dir);
    expect(reports.some((r) => r.findings.some((f) => f.id === "panel-derive-walk-truncated"))).toBe(true);
  });

  it("does not read an oversized sibling seal.json in the wasm seal-XOR gate", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-wasm-seal-cap-"));
    dirs.push(dir);
    const sealPath = oversizedSeal(dir);

    const wasm = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
    const report = lintWasmSealXorKnownPlaintextBuffer(wasm, {
      path: join(dir, "main.wasm"),
      sealPath,
    });
    expect(report.oneLineAdvice).toMatch(/larger than|scan window|truncated/i);
    expect(report.truncated).toBe(true);
  });
});
