import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { lintWasmSealXorKnownPlaintextFile } from "../src/engine/wasm-seal-xor-known-plaintext-lint.js";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function wasmFixture(): { dir: string; wasm: string } {
  const dir = mkdtempSync(join(tmpdir(), "bla-seal-decoy-"));
  dirs.push(dir);
  const wasm = join(dir, "core.wasm");
  writeFileSync(wasm, Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
  return { dir, wasm };
}

describe("wasm seal XOR lint sibling seal selection", () => {
  it("uses a revision from another sibling when seal.json is a decoy without one", () => {
    const { dir, wasm } = wasmFixture();
    writeFileSync(join(dir, "seal.json"), JSON.stringify({ revision: "not-a-digest" }));
    const revision = "a".repeat(64);
    writeFileSync(join(dir, "entitlement-seal.json"), JSON.stringify({ revision }));

    const report = lintWasmSealXorKnownPlaintextFile(wasm);
    expect(report.revisionPrefix).toBe(revision.slice(0, 12));
    expect(report.sealPath).toBe(join(dir, "entitlement-seal.json"));
  });

  it("prefers a real seal revision when a later preferred name shadows it", () => {
    const { dir, wasm } = wasmFixture();
    const revision = "b".repeat(64);
    writeFileSync(join(dir, ".bla-seal.json"), JSON.stringify({ revision }));
    writeFileSync(join(dir, "bla-seal.json"), "{ not json");

    const report = lintWasmSealXorKnownPlaintextFile(wasm);
    expect(report.revisionPrefix).toBe(revision.slice(0, 12));
    expect(report.sealPath).toBe(join(dir, ".bla-seal.json"));
  });
});
