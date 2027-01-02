import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";
import { verifyTarget } from "../src/engine/verifier.js";

const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("verify sidecar proof from an integrity-coverage matrix", () => {
  it("does not pass sidecar verification from a matrix that pins nothing", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-verify-empty-pins-"));
    tempDirs.push(dir);
    const target = join(dir, "license.cjs");
    writeFileSync(
      target,
      'module.exports = { check: (key) => key === "ENT-2026-SECRET-AB12CD34" };\n',
      "utf8",
    );
    writeFileSync(
      join(dir, "integrity-coverage.json"),
      JSON.stringify({ schema: "bla-integrity-coverage/v1", expectedSha256: {} }),
      "utf8",
    );

    const report = verifyTarget(target, undefined, { autoDetectBindings: true });

    const check = report.checks.find((c) => c.id === "sidecar-sibling-digest-integrity");
    expect(check?.passed).toBe(false);
    expect(report.overallPassed).toBe(false);
  });

  it("does not pass sidecar verification from a matrix that pins only another file", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-verify-other-pins-"));
    tempDirs.push(dir);
    const target = join(dir, "license.cjs");
    const sibling = join(dir, "other.cjs");
    const siblingSource = "module.exports = { other: 1 };\n";
    writeFileSync(target, 'module.exports = { check: (key) => key === "ENT-2026-SECRET-AB12CD34" };\n', "utf8");
    writeFileSync(sibling, siblingSource, "utf8");
    writeFileSync(
      join(dir, "integrity-coverage.json"),
      JSON.stringify({
        schema: "bla-integrity-coverage/v1",
        expectedSha256: { "other.cjs": createHash("sha256").update(siblingSource).digest("hex") },
      }),
      "utf8",
    );

    const report = verifyTarget(target, undefined, { autoDetectBindings: true });

    const failedCheck = report.checks.find(
      (c) => c.id === "sidecar-sibling-digest-integrity" && !c.passed,
    );
    const gap = report.defenseScoreGaps?.some((g) => g.id === "sidecar-entangle-not-enabled");
    expect(failedCheck !== undefined || gap === true).toBe(true);

    const explicit = verifyTarget(target, undefined, { sidecarEntangleEnabled: true });
    const explicitCheck = explicit.checks.find((c) => c.id === "sidecar-sibling-digest-integrity");
    expect(explicitCheck?.passed).toBe(false);
    expect(explicit.overallPassed).toBe(false);
  });

  it("does not use a sibling-only matrix instead of the target's own preamble", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-verify-other-pins-preamble-"));
    tempDirs.push(dir);
    const target = join(dir, "license.cjs");
    const sibling = join(dir, "other.cjs");
    const siblingSource = "module.exports = { other: 1 };\n";
    const original = join(dir, "license.original.cjs");
    writeFileSync(original, 'module.exports = { check: (key) => key === "ENT-2026-SECRET-AB12CD34" };\n', "utf8");
    writeFileSync(sibling, siblingSource, "utf8");

    const protectedRes = protectTarget({
      inputPath: original,
      outputPath: target,
      intensity: "balanced",
      seed: "verify-other-pins-preamble",
      honeySourceMaps: false,
      sidecarEntangle: true,
      sidecarEntanglePaths: ["other.cjs"],
    });
    expect(protectedRes.sidecarEntangle).toBe(true);
    // Alter the bound sibling and write a matrix pinning the altered bytes, so
    // the matrix alone would pass. The target's own preamble still expects the
    // original sibling digest and must be checked instead of the matrix.
    const alteredSibling = "module.exports = { other: 2 };\n";
    writeFileSync(sibling, alteredSibling, "utf8");
    writeFileSync(
      join(dir, "integrity-coverage.json"),
      JSON.stringify({
        schema: "bla-integrity-coverage/v1",
        expectedSha256: { "other.cjs": createHash("sha256").update(alteredSibling).digest("hex") },
      }),
      "utf8",
    );

    const report = verifyTarget(target, undefined, { autoDetectBindings: true });
    const check = report.checks.find((c) => c.id === "sidecar-sibling-digest-integrity");
    expect(check?.passed).toBe(false);
    expect(report.overallPassed).toBe(false);
  });

  it("does not let a target-only matrix replace the target's own preamble", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-verify-target-pins-preamble-"));
    tempDirs.push(dir);
    const target = join(dir, "license.cjs");
    const sibling = join(dir, "other.cjs");
    const original = join(dir, "license.original.cjs");
    writeFileSync(original, 'module.exports = { check: (key) => key === "ENT-2026-SECRET-AB12CD34" };\n', "utf8");
    writeFileSync(sibling, "module.exports = { other: 1 };\n", "utf8");

    const protectedRes = protectTarget({
      inputPath: original,
      outputPath: target,
      intensity: "balanced",
      seed: "verify-target-pins-preamble",
      honeySourceMaps: false,
      sidecarEntangle: true,
      sidecarEntanglePaths: ["other.cjs"],
    });
    expect(protectedRes.sidecarEntangle).toBe(true);
    // Alter the bound sibling, then pin only the target (not the sibling) in a
    // matrix. The matrix alone passes; the target's own preamble still expects
    // the original sibling digest and must fail.
    writeFileSync(sibling, "module.exports = { other: 2 };\n", "utf8");
    const targetBytes = readFileSync(target);
    writeFileSync(
      join(dir, "integrity-coverage.json"),
      JSON.stringify({
        schema: "bla-integrity-coverage/v1",
        expectedSha256: { "license.cjs": createHash("sha256").update(targetBytes).digest("hex") },
      }),
      "utf8",
    );

    const report = verifyTarget(target, undefined, { autoDetectBindings: true });
    const check = report.checks.find((c) => c.id === "sidecar-sibling-digest-integrity");
    expect(check?.passed).toBe(false);
    expect(report.overallPassed).toBe(false);
  });

  it("still accepts a matrix that pins the target", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-verify-valid-pins-"));
    tempDirs.push(dir);
    const target = join(dir, "license.cjs");
    const source = 'module.exports = { check: (key) => key === "ENT-2026-SECRET-AB12CD34" };\n';
    writeFileSync(target, source, "utf8");
    writeFileSync(
      join(dir, "integrity-coverage.json"),
      JSON.stringify({
        schema: "bla-integrity-coverage/v1",
        expectedSha256: { "license.cjs": createHash("sha256").update(source).digest("hex") },
      }),
      "utf8",
    );

    const report = verifyTarget(target, undefined, { autoDetectBindings: true });
    expect(report.checks.some((c) => c.id === "sidecar-sibling-digest-integrity")).toBe(false);
  });

  it("does not demand an embedded WASM note on the matrix path when a sibling or option enables binding", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-verify-wasm-matrix-sibling-"));
    tempDirs.push(dir);
    const target = join(dir, "core.wasm");
    const wasmBytes = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
    writeFileSync(target, wasmBytes);
    // A sibling Python entry declaring `core.wasm` in `_sc_sidecars_` sets
    // `bindingDetectedOrRequired = true`, but the WASM target itself carries no
    // `bla.sidecar.v1` custom section; a matrix pinning the target must still pass.
    writeFileSync(
      join(dir, "policy.py"),
      '# integrity binding mismatch\n_sc_sidecars_deadbeef = ["core.wasm"]\n',
      "utf8",
    );
    writeFileSync(
      join(dir, "integrity-coverage.json"),
      JSON.stringify({
        schema: "bla-integrity-coverage/v1",
        expectedSha256: { "core.wasm": createHash("sha256").update(wasmBytes).digest("hex") },
      }),
      "utf8",
    );

    const auto = verifyTarget(target, undefined, { autoDetectBindings: true });
    expect(auto.checks.some((c) => c.id === "sidecar-sibling-digest-integrity")).toBe(false);

    const explicit = verifyTarget(target, undefined, { sidecarEntangleEnabled: true });
    expect(explicit.checks.some((c) => c.id === "sidecar-sibling-digest-integrity")).toBe(false);
  });
});
