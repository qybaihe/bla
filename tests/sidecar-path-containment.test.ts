import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";
import { verifyTarget } from "../src/engine/verifier.js";
import { packAsarBuffer, unpackAsarBuffer } from "../src/shields/formats/asar.js";
import { ASAR_SIDECAR_ARCHIVE_NOTE_PATH } from "../src/shields/runtime/sidecar-entangle.js";

/**
 * `sidecarEntanglePaths` accepts a sibling path relative to the protected
 * module directory or an absolute path. Protect used to bind the caller's raw
 * string as the sidecar digest label, while the offline verifier reads bound
 * siblings relative to the artifact directory and refuses absolute or escaping
 * paths. An absolute path inside the output directory therefore produced a
 * binding its own `bla verify` rejected, and a `../` or outside absolute path
 * was read and digested from outside the output directory instead of being
 * skipped and reported.
 */
const dirs: string[] = [];
function scratch(name: string): string {
  const dir = mkdtempSync(join(tmpdir(), `bla-sidecar-paths-${name}-`));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function writeEntry(dir: string): { entry: string; out: string } {
  const entry = join(dir, "main.js");
  const out = join(dir, "main.out.js");
  writeFileSync(entry, "module.exports = { v: 1 };\n", "utf8");
  return { entry, out };
}

describe("sidecarEntanglePaths stays inside the output directory and verifies", () => {
  it("normalizes an absolute sidecar path inside the output directory to a relative label that verify accepts", () => {
    const dir = scratch("abs-inside");
    const { entry, out } = writeEntry(dir);
    const sidecar = join(dir, "sib.bin");
    writeFileSync(sidecar, "sidecar-payload\n", "utf8");

    const res = protectTarget({
      inputPath: entry,
      outputPath: out,
      intensity: "balanced",
      seed: "abs-inside-seed",
      honeySourceMaps: false,
      sidecarEntangle: true,
      sidecarEntanglePaths: [sidecar],
    });
    expect(res.sidecarEntangle).toBe(true);
    expect(res.sidecarEntangleSkipped).toBeUndefined();

    const report = verifyTarget(out, entry, { autoDetectBindings: true });
    const sidecarCheck = report.checks.find((c) => c.id === "sidecar-sibling-digest-integrity");
    expect(sidecarCheck).toBeUndefined();
    expect(report.overallPassed).toBe(true);

    // Tampering the acknowledged sidecar still fails closed offline.
    writeFileSync(sidecar, "tampered\n", "utf8");
    const tampered = verifyTarget(out, entry, { autoDetectBindings: true });
    expect(tampered.checks.find((c) => c.id === "sidecar-sibling-digest-integrity")?.passed).toBe(false);
  });

  it("skips an absolute sidecar path outside the output directory and names it", () => {
    const dir = scratch("abs-outside");
    const outDir = join(dir, "out");
    mkdirSync(outDir, { recursive: true });
    const entry = join(dir, "in.js");
    const out = join(outDir, "app.js");
    writeFileSync(entry, "module.exports = { v: 1 };\n", "utf8");
    const outside = join(dir, "outside.bin");
    writeFileSync(outside, "outside-bytes\n", "utf8");

    const res = protectTarget({
      inputPath: entry,
      outputPath: out,
      intensity: "balanced",
      seed: "abs-outside-seed",
      honeySourceMaps: false,
      sidecarEntangle: true,
      sidecarEntanglePaths: [outside],
    });
    expect(res.sidecarEntangle).toBeUndefined();
    expect(res.sidecarEntangleSkipped).toEqual([outside]);
  });

  it("skips a relative sidecar path that escapes the output directory and names it", () => {
    const dir = scratch("rel-escape");
    const outDir = join(dir, "out");
    mkdirSync(outDir, { recursive: true });
    const entry = join(dir, "in.js");
    const out = join(outDir, "app.js");
    writeFileSync(entry, "module.exports = { v: 1 };\n", "utf8");
    writeFileSync(join(dir, "outside.bin"), "outside-bytes\n", "utf8");

    const res = protectTarget({
      inputPath: entry,
      outputPath: out,
      intensity: "balanced",
      seed: "rel-escape-seed",
      honeySourceMaps: false,
      sidecarEntangle: true,
      sidecarEntanglePaths: ["../outside.bin"],
    });
    expect(res.sidecarEntangle).toBeUndefined();
    expect(res.sidecarEntangleSkipped).toEqual(["../outside.bin"]);
  });

  it("keeps a contained relative sidecar in a subdirectory bound and verifiable", () => {
    const dir = scratch("sub-rel");
    const { entry, out } = writeEntry(dir);
    mkdirSync(join(dir, "assets"), { recursive: true });
    writeFileSync(join(dir, "assets", "sib.bin"), "sub-sidecar\n", "utf8");

    const res = protectTarget({
      inputPath: entry,
      outputPath: out,
      intensity: "balanced",
      seed: "sub-rel-seed",
      honeySourceMaps: false,
      sidecarEntangle: true,
      sidecarEntanglePaths: ["assets/sib.bin"],
    });
    expect(res.sidecarEntangle).toBe(true);
    const report = verifyTarget(out, entry, { autoDetectBindings: true });
    expect(report.overallPassed).toBe(true);
  });

  it("ASAR skips a disk sidecar outside the output directory and binds a contained absolute one", () => {
    const dir = scratch("asar-contained");
    const input = join(dir, "app.asar");
    const outDir = join(dir, "out");
    mkdirSync(outDir, { recursive: true });
    const output = join(outDir, "app.asar");
    writeFileSync(
      input,
      packAsarBuffer([
        { relativePath: "main.js", content: Buffer.from("exports.x = 1;\n") },
        { relativePath: "package.json", content: Buffer.from('{"main":"main.js"}\n') },
      ]),
    );
    const outside = join(dir, "outside.bin");
    writeFileSync(outside, "outside\n", "utf8");
    const contained = join(outDir, "sib.bin");
    writeFileSync(contained, "inside\n", "utf8");

    const res = protectTarget({
      inputPath: input,
      outputPath: output,
      intensity: "balanced",
      seed: "asar-contained-seed",
      sidecarEntangle: true,
      sidecarEntanglePaths: [outside, contained],
    });
    expect(res.sidecarEntangle).toBe(true);
    expect(res.sidecarEntangleSkipped).toEqual([outside]);
    const members = unpackAsarBuffer(readFileSync(output));
    const note = members.find((m) => m.relativePath === ASAR_SIDECAR_ARCHIVE_NOTE_PATH);
    expect(note).toBeDefined();
    expect(note!.content.toString("utf8")).toContain('"sib.bin"');
    expect(note!.content.toString("utf8")).not.toContain(contained);
  });
});
