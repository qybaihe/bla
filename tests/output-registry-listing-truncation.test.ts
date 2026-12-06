import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { listKnownBlaOutputsWithStatus, registerBlaOutput } from "../src/core/output-registry.js";

/**
 * The packaging gate lists the BLA-hardened outputs it leaves out of a scan and
 * caps that list at 24 entries. `walkBounded` stops at the cap silently, so the
 * gate could not tell "24 outputs were skipped" from "at least 24 were skipped",
 * and the advice line understated the tree with no marker — the one bounded scan
 * in the repository that did not name its own cutoff.
 */

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("the known-output listing reports its own cutoff", () => {
  it("flags a listing that hit the cap", () => {
    const dir = tempDir("bla-registry-cap-");
    const stateRoot = join(dir, "state");
    mkdirSync(join(dir, "dist"), { recursive: true });
    for (let i = 0; i < 30; i += 1) {
      const file = join(dir, "dist", `chunk-${i}.js`);
      writeFileSync(file, `exports.chunk${i} = ${i};\n`);
      registerBlaOutput(file, stateRoot);
    }

    const listing = listKnownBlaOutputsWithStatus(dir, { stateRoot, maxListed: 24 });

    expect(listing.listed).toHaveLength(24);
    expect(listing.truncated).toBe(true);
  });

  it("does not flag a listing that fits", () => {
    const dir = tempDir("bla-registry-fit-");
    const stateRoot = join(dir, "state");
    mkdirSync(join(dir, "dist"), { recursive: true });
    for (let i = 0; i < 3; i += 1) {
      const file = join(dir, "dist", `chunk-${i}.js`);
      writeFileSync(file, `exports.chunk${i} = ${i};\n`);
      registerBlaOutput(file, stateRoot);
    }

    const listing = listKnownBlaOutputsWithStatus(dir, { stateRoot, maxListed: 24 });

    expect(listing.listed).toHaveLength(3);
    expect(listing.truncated).toBe(false);
  });
});
