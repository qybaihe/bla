import { describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { protectPythonPycBuffer } from "../src/shields/formats/python.js";
import { protectTarget } from "../src/engine/protector.js";
import { PY3, python3 } from "./helpers/python-interpreter.js";

// SF-12: when the requested bytecode weave cannot run (unsupported magic on a
// VALID pyc), the result must say protection was skipped instead of reporting
// hardened success with fabricated decoy counts and a countered vector.
function compile313Pyc(): Buffer {
  const dir = mkdtempSync(join(tmpdir(), "bla-sf12-"));
  try {
    const src = join(dir, "sample.py");
    const pyc = join(dir, "sample.pyc");
    writeFileSync(src, "def calculate(x, y):\n    return x + y\n", "utf8");
    execFileSync(
      python3(),
      ["-c", `import py_compile; py_compile.compile(${JSON.stringify(src)}, cfile=${JSON.stringify(pyc)}, doraise=True)`],
      { stdio: "pipe" },
    );
    return readFileSync(pyc);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe.skipIf(!PY3)("pyc weave skip honesty", () => {
  it("surfaces weaveSkipReason and zero decoys for unsupported magic", () => {
    const raw = compile313Pyc();
    const magic = raw.readUInt16LE(0);
    if ([3495, 3531].includes(magic)) return; // supported interpreter: weave runs
    const res = protectPythonPycBuffer(raw, {
      intensity: "balanced",
      seed: "sf12-seed",
      weaveDecoys: true,
    });
    expect(res.weaveSkipReason).toBeDefined();
    expect(res.decoyCodeObjectsInjected).toBe(0);
    expect(res.weaveDecoys).toBe(false);
  });

  it("protectTarget reports protectionSkipped and no marshal vector when weave was skipped", () => {
    const raw = compile313Pyc();
    const magic = raw.readUInt16LE(0);
    if ([3495, 3531].includes(magic)) return;
    const dir = mkdtempSync(join(tmpdir(), "bla-sf12-target-"));
    try {
      const input = join(dir, "fixture.pyc");
      const out = join(dir, "fixture.protected.pyc");
      writeFileSync(input, raw);
      const result = protectTarget({
        inputPath: input,
        outputPath: out,
        intensity: "balanced",
        seed: "sf12-seed",
        weaveDecoys: true,
      });
      expect(result.protectionSkipped).toBeDefined();
      expect(result.counteredReaVectors).not.toContain("python-pyc-marshal");
      expect(result.metrics.decoyFunctionsInjected).toBe(0);
      expect(result.weaveSkipReason).toBeDefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
