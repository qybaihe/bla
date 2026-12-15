import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyTarget } from "../src/engine/verifier.js";
import { protectWasmBinary } from "../src/shields/formats/wasm.js";

// SF-05: a caller-supplied honesty flag must never manufacture a verdict.
// `wasmExportRenameApplied:true` on an artifact whose exports were NOT renamed
// must not be echoed as applied, and the defense score must not rise from it.
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function tinyWasm(): Buffer {
  // Minimal valid module exporting `compute_score(i32) -> i32` = x * 42 + 7
  // (verbatim fixture shape from multi-format-shields.test.ts).
  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
    0x03, 0x02, 0x01, 0x00,
    0x07, 0x11, 0x01, 0x0d, 0x63, 0x6f, 0x6d, 0x70,
    0x75, 0x74, 0x65, 0x5f, 0x73, 0x63, 0x6f, 0x72,
    0x65, 0x00, 0x00,
    0x0a, 0x0c, 0x01, 0x0a, 0x00, 0x20, 0x00, 0x41,
    0x2a, 0x6c, 0x41, 0x07, 0x6a, 0x0b,
  ]);
}

describe("verifier caller honesty flags", () => {
  it("ignores a fabricated wasmExportRenameApplied flag", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-sf05-"));
    dirs.push(dir);
    const path = join(dir, "plain.wasm");
    writeFileSync(path, tinyWasm());
    const plain = verifyTarget(path);
    const flagged = verifyTarget(path, undefined, { wasmExportRenameApplied: true });
    expect(flagged.wasmExportRenameApplied).toBe(plain.wasmExportRenameApplied ?? false);
    expect(flagged.defenseScore).toBe(plain.defenseScore);
  });

  it("still credits a real rename detected from bytes", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-sf05-"));
    dirs.push(dir);
    const raw = tinyWasm();
    const protectedBuf = protectWasmBinary(raw, { intensity: "maximum", seed: "sf05-seed" }).buffer;
    const path = join(dir, "protected.wasm");
    writeFileSync(path, protectedBuf);
    const origPath = join(dir, "original.wasm");
    writeFileSync(origPath, raw);
    const detected = verifyTarget(path, origPath, { autoDetectBindings: true });
    expect(detected.wasmExportRenameApplied).toBe(true);
  });
});
