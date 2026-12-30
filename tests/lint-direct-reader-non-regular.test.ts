import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { lintSealCommitmentFile } from "../src/engine/seal-commitment-lint.js";
import { lintWasmParamCarrierFile } from "../src/engine/wasm-param-carrier-lint.js";

/**
 * These direct file wrappers are public library exports, CLI subcommands, and
 * MCP tools. `lintWasmParamCarrierFile` opened the path with `openSync("r")`
 * before any regular-file check, and `lintSealCommitmentFile` stat'ed then
 * called `readFileSync`; a directory, FIFO, device, or swapped path was not
 * rejected as non-regular. A symlink that resolves to a regular file must keep
 * working for an explicit lint target.
 */

const dirs: string[] = [];
function scratch(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const canSymlink = (() => {
  const probe = scratch("bla-lint-symlink-probe-");
  try {
    writeFileSync(join(probe, "a"), "a");
    symlinkSync(join(probe, "a"), join(probe, "b"));
    return true;
  } catch {
    return false;
  }
})();

describe("direct lint readers reject non-regular targets", () => {
  it("wasm-param refuses a directory target", () => {
    const dir = scratch("bla-wasm-param-dir-");
    expect(() => lintWasmParamCarrierFile(dir)).toThrow(/not a regular file/);
  });

  it("seal-commitment refuses a directory target", () => {
    const dir = scratch("bla-seal-dir-");
    expect(() => lintSealCommitmentFile(dir)).toThrow(/not a regular file/);
  });

  it.skipIf(!canSymlink)("still lints an explicit symlink that resolves to a regular file", () => {
    const dir = scratch("bla-lint-symlink-");
    const wasm = join(dir, "core.wasm");
    writeFileSync(wasm, Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
    const wasmLink = join(dir, "link.wasm");
    symlinkSync(wasm, wasmLink);
    expect(lintWasmParamCarrierFile(wasmLink).shouldRefuseBankrupt).toBe(false);

    const seal = join(dir, "seal.json");
    writeFileSync(
      seal,
      JSON.stringify({ algorithm: "sha256", revision: "a".repeat(64) }),
      "utf8",
    );
    const sealLink = join(dir, "link.seal.json");
    symlinkSync(seal, sealLink);
    expect(lintSealCommitmentFile(sealLink).findings.some((f) => f.id === "seal-oversized-sidecar")).toBe(
      false,
    );
  });
});
