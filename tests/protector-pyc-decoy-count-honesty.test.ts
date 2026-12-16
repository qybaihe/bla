import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";
import { protectPythonPycBuffer } from "../src/shields/formats/python.js";

function u32(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n >>> 0, 0);
  return b;
}

function i32(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeInt32LE(n, 0);
  return b;
}

function shortAscii(text: string): Buffer {
  const raw = Buffer.from(text, "ascii");
  return Buffer.concat([Buffer.from([0x7a, raw.length]), raw]);
}

// Minimal valid CPython 3.11+ marshal root code object (`return None`) with the
// requested PEP 552 magic so tests cover weavable (3495) and trailer-only
// (3571 / CPython 3.13) magics without depending on a host Python version.
function buildMinimalPyc(magic: number): Buffer {
  const header = Buffer.alloc(16);
  header.writeUInt16LE(magic, 0);
  header[2] = 0x0d;
  header[3] = 0x0a;
  const emptyTuple = Buffer.from([0x29, 0]);
  const emptyBytes = Buffer.concat([Buffer.from([0x73]), u32(0)]);
  const code = Buffer.concat([
    Buffer.from([0x63]), // TYPE_CODE
    u32(0), // argcount
    u32(0), // posonlyargcount
    u32(0), // kwonlyargcount
    i32(1), // stacksize
    i32(0x40), // flags (CO_NOFREE)
    Buffer.from([0x73]), // co_code: RESUME 0; LOAD_CONST 0; RETURN_VALUE
    u32(6),
    Buffer.from([0x97, 0, 0x64, 0, 0x53, 0]),
    Buffer.from([0x29, 1, 0x4e]), // co_consts: (None,)
    emptyTuple, // co_names
    emptyTuple, // co_localsplusnames
    emptyBytes, // co_localspluskinds
    shortAscii("app.py"), // co_filename
    shortAscii("<module>"), // co_name
    shortAscii("<module>"), // co_qualname
    i32(1), // co_firstlineno
    emptyBytes, // co_linetable
    emptyBytes, // co_exceptiontable
  ]);
  return Buffer.concat([header, code]);
}

const tempDirs: string[] = [];
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("protector reports the pyc decoy counts the shield actually produced", () => {
  it("reports 0 decoy functions instead of a fabricated 14 when weave is off", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-pyc-count-off-"));
    tempDirs.push(dir);
    const input = join(dir, "app.pyc");
    writeFileSync(input, buildMinimalPyc(3495));

    const res = protectTarget({
      inputPath: input,
      outputPath: join(dir, "app.shielded.pyc"),
      intensity: "balanced",
      seed: "pyc-count-off",
    });

    expect(res.metrics.decoyFunctionsInjected).toBe(0);
    expect(res.counteredReaVectors).toContain("python-pyc-marshal");
  });

  it("reports 0 decoy functions for trailer-protected pyc magics without a weaver", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-pyc-count-skip-"));
    tempDirs.push(dir);
    const raw = buildMinimalPyc(3571);
    const input = join(dir, "app.pyc");
    writeFileSync(input, raw);

    const direct = protectPythonPycBuffer(raw, {
      intensity: "balanced",
      seed: "pyc-count-skip",
      weaveDecoys: true,
    });
    const res = protectTarget({
      inputPath: input,
      outputPath: join(dir, "app.shielded.pyc"),
      intensity: "balanced",
      seed: "pyc-count-skip",
      weaveDecoys: true,
    });

    expect(direct.decoyCodeObjectsInjected).toBe(0);
    expect(res.protectionSkipped).toBeUndefined();
    expect(res.weaveSkipReason).toMatch(/trailer-only protection was still applied/);
    expect(res.metrics.decoyFunctionsInjected).toBe(0);
    expect(res.counteredReaVectors).toContain("python-pyc-marshal");
  });

  it("reports the exact woven decoy code object count on a weavable pyc", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-pyc-count-woven-"));
    tempDirs.push(dir);
    const raw = buildMinimalPyc(3495);
    const input = join(dir, "app.pyc");
    writeFileSync(input, raw);

    const direct = protectPythonPycBuffer(raw, {
      intensity: "bankrupt",
      seed: "pyc-count-woven",
      weaveDecoys: true,
    });
    const res = protectTarget({
      inputPath: input,
      outputPath: join(dir, "app.shielded.pyc"),
      intensity: "bankrupt",
      seed: "pyc-count-woven",
      weaveDecoys: true,
    });

    expect(direct.decoyCodeObjectsInjected).toBeGreaterThan(0);
    expect(res.metrics.decoyFunctionsInjected).toBe(direct.decoyCodeObjectsInjected);
  });
});
