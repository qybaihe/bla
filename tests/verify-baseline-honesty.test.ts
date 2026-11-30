import { mkdirSync, mkdtempSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { afterEach, describe, expect, it } from "vitest";
import { hardenProject } from "../src/engine/harden.js";
import { protectTarget } from "../src/engine/protector.js";
import { verifyTarget } from "../src/engine/verifier.js";
import { bindWasmSidecarEntanglement } from "../src/shields/runtime/sidecar-entangle.js";

const dirs: string[] = [];
const dir = (): string => {
  const d = mkdtempSync(join(tmpdir(), "bla-verify-baseline-"));
  dirs.push(d);
  return d;
};

afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

/** Windows needs Developer Mode or elevation to create symlinks; probe instead of assuming. */
const canCreateSymlinks = (() => {
  const probe = mkdtempSync(join(tmpdir(), "bla-symlink-probe-"));
  try {
    writeFileSync(join(probe, "target"), "x", "utf8");
    symlinkSync(join(probe, "target"), join(probe, "link"));
    return true;
  } catch {
    return false;
  } finally {
    rmSync(probe, { recursive: true, force: true });
  }
})();

const SOURCE = `function license(fingerprint) { return fingerprint === "abcd"; }\nmodule.exports = { license };\n`;

function amplification(report: ReturnType<typeof verifyTarget>) {
  const check = report.checks.find((c) => c.id === "token-bankruptcy-amplification");
  expect(check).toBeDefined();
  return check!;
}

describe("verify reports where the amplification baseline came from", () => {
  it("marks the baseline as measured when an original artifact is supplied", () => {
    const base = dir();
    const original = join(base, "app.original.js");
    const protectedPath = join(base, "app.js");
    writeFileSync(original, SOURCE, "utf8");
    writeFileSync(protectedPath, SOURCE, "utf8");

    const report = verifyTarget(protectedPath, original);
    const check = amplification(report);
    expect(check.baselineSource).toBe("measured");
    expect(check.details).not.toContain("assumed baseline");
  });

  it("marks the baseline as assumed when no original artifact is supplied", () => {
    const base = dir();
    const protectedPath = join(base, "app.js");
    writeFileSync(protectedPath, SOURCE, "utf8");

    const report = verifyTarget(protectedPath);
    const check = amplification(report);
    expect(check.baselineSource).toBe("assumed");
    expect(check.details).toContain("assumed baseline");
    expect(check.details).toContain("bla verify <target> <original>");
  });
});

function hardenNodePair(): { entry: string; original: string; sibling: string; outDir: string } {
  const base = dir();
  const state = dir();
  writeFileSync(
    join(base, "package.json"),
    JSON.stringify({ name: "verify-sidecar-pair", version: "1.0.0", main: "dist/main.cjs" }),
  );
  mkdirSync(join(base, "dist"), { recursive: true });
  const original = join(base, "dist", "main.cjs");
  writeFileSync(original, 'const s = require("./sidecar.js");\nmodule.exports = { run: () => s.v + 1 };\n');
  writeFileSync(join(base, "dist", "sidecar.js"), "module.exports = { v: 41 };\n");

  const hardened = hardenProject({
    directory: base,
    intensity: "bankrupt",
    seed: "verify-sidecar-honesty",
    selfSeal: true,
    sidecarEntangle: true,
    applyStateRoot: state,
  });
  expect(hardened.overallSuccess).toBe(true);
  const outDir = join(hardened.outputDirectory, "dist");
  return {
    entry: join(outDir, "main.cjs"),
    original,
    sibling: join(outDir, "sidecar.js"),
    outDir,
  };
}

function expectSiblingIntegrityFailure(report: ReturnType<typeof verifyTarget>, intactScore?: number) {
  expect(report.overallPassed).toBe(false);
  const check = report.checks.find((c) => c.id === "sidecar-sibling-digest-integrity");
  expect(check).toBeDefined();
  expect(check!.passed).toBe(false);
  expect(report.defenseScoreGaps?.some((g) => g.id === "sidecar-entangle-not-enabled")).toBe(true);
  if (intactScore !== undefined) expect(report.defenseScore).toBeLessThan(intactScore);
}

describe("verify checks bound sidecar sibling bytes offline", () => {
  it("passes an untampered self-sealed and sidecar-entangled tree", () => {
    const { entry, original } = hardenNodePair();
    const report = verifyTarget(entry, original, { autoDetectBindings: true });

    expect(report.overallPassed).toBe(true);
    expect(report.defenseScoreGaps?.some((g) => g.id === "sidecar-entangle-not-enabled")).toBe(false);
  }, 120_000);

  it("fails verify when a bound JS sibling is tampered", () => {
    const { entry, original, sibling } = hardenNodePair();
    const intact = verifyTarget(entry, original, { autoDetectBindings: true });
    expect(intact.overallPassed).toBe(true);

    writeFileSync(sibling, "module.exports = { v: 42 };\n");
    expectSiblingIntegrityFailure(
      verifyTarget(entry, original, { autoDetectBindings: true }),
      intact.defenseScore,
    );
    expectSiblingIntegrityFailure(
      verifyTarget(entry, original, { sidecarEntangleEnabled: true }),
      intact.defenseScore,
    );
  }, 120_000);

  it("fails verify when a bound JS sibling is deleted", () => {
    const { entry, original, sibling } = hardenNodePair();
    rmSync(sibling);

    expectSiblingIntegrityFailure(verifyTarget(entry, original, { autoDetectBindings: true }));
  }, 120_000);

  it.skipIf(!canCreateSymlinks)("recomputes JS preamble digests when no coverage matrix exists and rejects symlinks", () => {
    const base = dir();
    const input = join(base, "in", "app.cjs");
    const entry = join(base, "out", "app.cjs");
    const sibling = join(base, "out", "sib.bin");
    mkdirSync(dirname(input), { recursive: true });
    mkdirSync(dirname(entry), { recursive: true });
    writeFileSync(input, "module.exports = { ok: 1 };\n");
    writeFileSync(sibling, "pinned-payload\n");

    const protectedRes = protectTarget({
      inputPath: input,
      outputPath: entry,
      intensity: "balanced",
      seed: "verify-js-preamble-only",
      honeySourceMaps: false,
      sidecarEntangle: true,
      sidecarEntanglePaths: ["sib.bin"],
    });
    expect(protectedRes.sidecarEntangle).toBe(true);
    expect(verifyTarget(entry, input, { autoDetectBindings: true }).overallPassed).toBe(true);

    writeFileSync(sibling, "tampered-payload\n");
    expectSiblingIntegrityFailure(verifyTarget(entry, input, { autoDetectBindings: true }));

    const outside = join(base, "outside.bin");
    writeFileSync(outside, "pinned-payload\n");
    unlinkSync(sibling);
    symlinkSync(outside, sibling);
    expectSiblingIntegrityFailure(verifyTarget(entry, input, { autoDetectBindings: true }));
  });

  it("fails verify when a WASM custom-section sidecar sibling is tampered", () => {
    const base = dir();
    const wasm = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
      0x03, 0x02, 0x01, 0x00,
      0x07, 0x11, 0x01, 0x0d, 0x63, 0x6f, 0x6d, 0x70,
      0x75, 0x74, 0x65, 0x5f, 0x73, 0x63, 0x6f, 0x72,
      0x65, 0x00, 0x00,
      0x0a, 0x0c, 0x01, 0x0a, 0x00, 0x20, 0x00, 0x41,
      0x2a, 0x6c, 0x41, 0x07, 0x6a, 0x0b,
    ]);
    const bound = bindWasmSidecarEntanglement({
      entryPath: "core.wasm",
      sidecarPaths: ["sib.bin"],
      seedTag: "verify-target-wasm",
      entryBytes: wasm,
      sidecarBytes: [Buffer.from("wasm-sidecar\n")],
    });
    const entry = join(base, "core.wasm");
    const sibling = join(base, "sib.bin");
    writeFileSync(entry, bound.bytes);
    writeFileSync(sibling, "wasm-sidecar\n");

    const intact = verifyTarget(entry, undefined, { autoDetectBindings: true });
    expect(
      intact.checks.find((c) => c.id === "sidecar-sibling-digest-integrity")?.passed ?? true,
    ).toBe(true);
    expect(intact.defenseScoreGaps?.some((g) => g.id === "sidecar-entangle-not-enabled")).toBe(false);

    writeFileSync(sibling, "wasm-tampered\n");
    expectSiblingIntegrityFailure(verifyTarget(entry, undefined, { autoDetectBindings: true }));
  });

  it("fails closed when sidecarEntangleEnabled is required but the JS preamble is absent", () => {
    const base = dir();
    const original = join(base, "app.cjs");
    const entry = join(base, "app.out.cjs");
    writeFileSync(original, "module.exports = { ok: 1 };\n");
    protectTarget({
      inputPath: original,
      outputPath: entry,
      intensity: "bankrupt",
      seed: "verify-missing-preamble",
      honeySourceMaps: false,
      sidecarEntangle: false,
    });

    expectSiblingIntegrityFailure(verifyTarget(entry, original, { sidecarEntangleEnabled: true }));
  });
});