import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverHardenTargets } from "../src/engine/harden.js";
import { registerBlaOutput } from "../src/core/output-registry.js";

const tempDirs: string[] = [];
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): { dir: string; stateRoot: string } {
  const dir = mkdtempSync(join(tmpdir(), "bla-single-reg-"));
  const stateRoot = mkdtempSync(join(tmpdir(), "bla-single-reg-state-"));
  tempDirs.push(dir, stateRoot);
  return { dir, stateRoot };
}

describe("single-file discovery refuses to re-harden BLA's own output", () => {
  it("refuses a file the output registry already knows", () => {
    const { dir, stateRoot } = scratch();
    const output = join(dir, "app.shielded.js");
    writeFileSync(output, "module.exports = { hardened: true };\n", "utf8");
    // Record it as an output BLA wrote; the directory walk already skips these.
    registerBlaOutput(output, stateRoot);

    expect(() => discoverHardenTargets(output, { stateRoot })).toThrow(/BLA output/i);
  });

  it("still returns a normal, unregistered single file", () => {
    const { dir, stateRoot } = scratch();
    const input = join(dir, "app.js");
    writeFileSync(input, "module.exports = { answer: 42 };\n", "utf8");

    const result = discoverHardenTargets(input, { stateRoot });
    expect(result.artifacts.map((a) => a.path)).toEqual([input]);
  });
});
