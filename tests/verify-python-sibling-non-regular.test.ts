import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyTarget } from "../src/engine/verifier.js";

/**
 * Auto-detect scans sibling `.py` entries for a sidecar binding. That scan must
 * never follow a symlink or read a non-regular path: a symlink to an outside
 * file would bind the artifact to bytes outside the directory, and a FIFO
 * would block verification forever.
 */

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-verify-py-sibling-"));
  dirs.push(dir);
  return dir;
}

const canCreateSymlinks = (() => {
  const probe = scratch();
  try {
    writeFileSync(join(probe, "target"), "x", "utf8");
    symlinkSync(join(probe, "target"), join(probe, "link"));
    return true;
  } catch {
    return false;
  }
})();

const SIBLING_MARKER =
  '# integrity binding mismatch\n_sc_sidecars_deadbeef = ["app.js"]\n';

function targetGaps(dir: string): readonly string[] {
  const report = verifyTarget(join(dir, "app.js"), undefined, { autoDetectBindings: true });
  return (report.defenseScoreGaps ?? []).map((gap) => gap.id);
}

describe("verify auto-detect ignores non-regular Python sidecar siblings", () => {
  it("still finds a real regular sibling that declares the artifact", () => {
    const dir = scratch();
    writeFileSync(join(dir, "app.js"), "module.exports = { value: 1 };\n", "utf8");
    writeFileSync(join(dir, "helper.py"), SIBLING_MARKER, "utf8");

    expect(targetGaps(dir)).not.toContain("sidecar-entangle-not-enabled");
  });

  it("skips a directory named like a Python sibling", () => {
    const dir = scratch();
    writeFileSync(join(dir, "app.js"), "module.exports = { value: 1 };\n", "utf8");
    mkdirSync(join(dir, "helper.py"));

    const report = verifyTarget(join(dir, "app.js"), undefined, { autoDetectBindings: true });
    expect(report.defenseScoreGaps?.map((gap) => gap.id)).toContain(
      "sidecar-entangle-not-enabled",
    );
  });

  it.skipIf(!canCreateSymlinks)("does not follow a symlinked Python sibling outside the directory", () => {
    const dir = scratch();
    const outside = scratch();
    writeFileSync(join(dir, "app.js"), "module.exports = { value: 1 };\n", "utf8");
    const realSibling = join(outside, "helper.py");
    writeFileSync(realSibling, SIBLING_MARKER, "utf8");
    symlinkSync(realSibling, join(dir, "helper.py"));

    const report = verifyTarget(join(dir, "app.js"), undefined, { autoDetectBindings: true });
    expect(report.defenseScoreGaps?.map((gap) => gap.id)).toContain(
      "sidecar-entangle-not-enabled",
    );
  });
});
