import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { hardenProject } from "../src/engine/harden.js";

/**
 * A non-apply harden run can protect every artifact in its current discovery
 * page while still leaving later pages unseen. A green `overallSuccess` in that
 * state is not a success for the project tree, so consumers must be able to
 * gate on it without separately interpreting `truncated`.
 */

const roots: string[] = [];
function scratch(): string {
  const root = mkdtempSync(join(tmpdir(), "bla-harden-truncated-success-"));
  roots.push(root);
  return root;
}
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("harden refuses success on a truncated discovery", () => {
  it("does not report overallSuccess for a run whose discovery was cut off", () => {
    const root = scratch();
    mkdirSync(join(root, "dist"), { recursive: true });
    writeFileSync(join(root, "dist", "a.cjs"), "module.exports = 1;\n");
    writeFileSync(join(root, "dist", "b.cjs"), "module.exports = 2;\n");

    const report = hardenProject({
      directory: root,
      maxArtifacts: 1,
      seed: "harden-truncated-success",
      intensity: "balanced",
    });

    expect(report.truncated).toBe(true);
    expect(report.overallSuccess).toBe(false);
  });
});