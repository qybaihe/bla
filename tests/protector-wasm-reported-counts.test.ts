import { mkdtempSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";
import { protectWasmBinary } from "../src/shields/formats/wasm.js";

// A minimal, valid WASM module with ONE exported function. The shield's export
// decoy count for this module is a real, small number, not the fixed 16/24 the
// protector used to report for every wasm artifact.
function buildOneExportWasm(): Buffer {
  const typeSection = Buffer.from([0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f]);
  const funcSection = Buffer.from([0x03, 0x02, 0x01, 0x00]);
  const expName = Buffer.from("answer");
  const expBody = Buffer.concat([Buffer.from([0x01]), Buffer.from([expName.length]), expName, Buffer.from([0x00, 0x00])]);
  const exportSection = Buffer.concat([Buffer.from([0x07, expBody.length]), expBody]);
  const body = Buffer.from([0x00, 0x41, 0x2a, 0x0b]); // i32.const 42; end
  const codePayload = Buffer.concat([Buffer.from([0x01]), Buffer.from([body.length]), body]);
  const codeSection = Buffer.concat([Buffer.from([0x0a, codePayload.length]), codePayload]);
  return Buffer.concat([
    Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]),
    typeSection,
    funcSection,
    exportSection,
    codeSection,
  ]);
}

const tempDirs: string[] = [];
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("protector reports the wasm decoy counts the shield actually produced", () => {
  it("does not hardcode decoyFunctionsInjected / fakeCrossReferencesCreated for wasm", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-wasm-count-"));
    tempDirs.push(dir);
    const input = join(dir, "app.wasm");
    const output = join(dir, "app.shielded.wasm");
    const raw = buildOneExportWasm();
    writeFileSync(input, raw);

    // The real shield has no code functions to flower in a module this small and
    // injects a count that depends on the export section, not a fixed 16.
    const direct = protectWasmBinary(raw, { intensity: "bankrupt", seed: "wasm-count" });

    const res = protectTarget({
      inputPath: input,
      outputPath: output,
      intensity: "bankrupt",
      seed: "wasm-count",
    });

    expect(res.metrics.decoyFunctionsInjected).toBe(direct.exportDecoysInjected);
    expect(res.metrics.decoyFunctionsInjected).not.toBe(16);
    // fakeCrossReferencesCreated must be derived from what shipped, not a fixed 24.
    expect(res.metrics.fakeCrossReferencesCreated).not.toBe(24);
    expect(res.metrics.fakeCrossReferencesCreated).toBe(
      direct.exportDecoysInjected + direct.codeFunctionsHardened + direct.bytecodeFlowerBlocksInjected,
    );
    // The protected bytes are still a valid module.
    expect(WebAssembly.validate(new Uint8Array(readFileSync(output)))).toBe(true);
  });
});
