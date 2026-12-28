import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { lintWasmSealXorKnownPlaintextFile } from "../src/engine/wasm-seal-xor-known-plaintext-lint.js";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function fixture(): { dir: string; wasm: string } {
  const dir = mkdtempSync(join(tmpdir(), "bla-seal-explicit-"));
  dirs.push(dir);
  const wasm = join(dir, "core.wasm");
  writeFileSync(wasm, Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
  return { dir, wasm };
}

describe("wasm seal-XOR lint explicit seal_path honesty", () => {
  it("marks a missing explicit seal_path as truncated instead of skipping silently", () => {
    const { dir, wasm } = fixture();
    const missingSeal = join(dir, "does-not-exist.json");

    const report = lintWasmSealXorKnownPlaintextFile(wasm, missingSeal);

    expect(report.truncated).toBe(true);
    expect(report.oneLineAdvice).toMatch(/not found|did not run|truncated/i);
  });

  it("marks a non-regular explicit seal_path as truncated", () => {
    const { dir, wasm } = fixture();
    const sealDir = join(dir, "seal-dir");
    mkdirSync(sealDir);

    const report = lintWasmSealXorKnownPlaintextFile(wasm, sealDir);

    expect(report.truncated).toBe(true);
    expect(report.oneLineAdvice).toMatch(/not a regular file|did not run|truncated/i);
  });

  it("keeps a plain module with no sibling seal and no explicit path unmarked", () => {
    const { wasm } = fixture();
    const report = lintWasmSealXorKnownPlaintextFile(wasm);
    expect(report.truncated).toBeUndefined();
  });

  it("treats an empty explicit seal_path like no explicit path instead of resolving cwd", () => {
    // `listSiblingSealCandidates` treats "" as "no explicit path" and searches
    // siblings; the guard must use the same truthy check so "" does not resolve
    // to process.cwd() and report the working directory as a non-regular seal.
    const { wasm } = fixture();

    const report = lintWasmSealXorKnownPlaintextFile(wasm, "");

    expect(report.truncated).toBeUndefined();
    expect(report.sealPath).toBeNull();
    expect(report.oneLineAdvice).not.toContain(process.cwd());
    expect(report.oneLineAdvice).toMatch(/No seal\.json revision available/i);
  });
});
