import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyWeaveTarget } from "../src/shields/weave/weave-decoy.js";

/**
 * `filesVerified` is documented as "candidate files actually examined". Binary
 * candidates (`.wasm`, `.pyc`, `.asar`, …) are discovered but never examined by
 * the JS/Python/native dispatch, so counting them as verified overstates the
 * coverage of a weave verdict. A verdict built from one file must not claim
 * three, and the truncation flag must stay honest about the gap.
 */
describe("verify-weave filesVerified honesty", () => {
  const dirs: string[] = [];
  const makeDir = (): string => {
    const dir = mkdtempSync(join(tmpdir(), "bla-weave-verified-"));
    dirs.push(dir);
    return dir;
  };
  afterEach(() => {
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  it("does not count a binary candidate it never examined", () => {
    const dir = makeDir();
    writeFileSync(join(dir, "main.js"), "export function license() { return true; }\n");
    writeFileSync(join(dir, "app.wasm"), Buffer.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]));
    const report = verifyWeaveTarget(dir);
    expect(report.filesVerified).toBe(report.files.length);
    expect(report.truncated).toBe(true);
  });

  it("reports zero verified files for a binary-only target", () => {
    const dir = makeDir();
    const wasm = join(dir, "app.wasm");
    writeFileSync(wasm, Buffer.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]));
    const report = verifyWeaveTarget(wasm);
    expect(report.filesVerified).toBe(0);
    expect(report.truncated).toBe(true);
  });
});