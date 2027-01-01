import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { lintWasmXorMaskSidecarFile } from "../src/engine/wasm-xor-mask-sidecar-lint.js";
import { lintWasmSealXorKnownPlaintextFile } from "../src/engine/wasm-seal-xor-known-plaintext-lint.js";

const dirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-wasm-lint-target-"));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("WASM sidecar file lints reject a missing or non-regular target", () => {
  it("wasm-xor-mask-sidecar throws for a missing path instead of returning a clean report", () => {
    const missing = join(tempDir(), "missing.wasm");
    expect(() => lintWasmXorMaskSidecarFile(missing)).toThrow(/not found/);
  });

  it("wasm-xor-mask-sidecar throws for a directory target", () => {
    const dir = tempDir();
    mkdirSync(join(dir, "target.wasm"));
    expect(() => lintWasmXorMaskSidecarFile(join(dir, "target.wasm"))).toThrow(/not a regular file/);
  });

  it("wasm-seal-xor-known-plaintext throws for a missing path instead of returning a clean report", () => {
    const missing = join(tempDir(), "missing.wasm");
    expect(() => lintWasmSealXorKnownPlaintextFile(missing)).toThrow(/not found/);
  });

  it("wasm-seal-xor-known-plaintext throws for a directory target", () => {
    const dir = tempDir();
    mkdirSync(join(dir, "target.wasm"));
    expect(() => lintWasmSealXorKnownPlaintextFile(join(dir, "target.wasm"))).toThrow(
      /not a regular file/,
    );
  });
});
