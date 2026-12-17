import * as fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { hardenProject, restoreHardenedProject } from "../src/engine/harden.js";

/**
 * `apply` promotes the run's own writes over the build output. The integrity
 * coverage matrix is one of those writes: `bla verify` and the
 * `integrity-coverage` gate read it from beside the artifact. When the matrix
 * is left behind, the promoted tree still lacks the evidence the verifier and
 * the gate need, and `restore` therefore cannot put it back.
 */

const roots: string[] = [];
function scratch(): string {
  const root = fs.mkdtempSync(join(tmpdir(), "bla-apply-coverage-"));
  roots.push(root);
  return root;
}
afterEach(() => {
  for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true });
});

const seed = "apply-promotes-integrity-coverage";
const app = "module.exports = 1;\n";

describe("apply promotes the integrity coverage matrix", () => {
  it("puts the matrix in the build output so the hardened tree carries its own evidence", () => {
    const project = scratch();
    const stateRoot = scratch();
    fs.mkdirSync(join(project, "dist"), { recursive: true });
    fs.writeFileSync(join(project, "dist", "app.cjs"), app);
    fs.writeFileSync(join(project, "dist", "worker.cjs"), app);

    const report = hardenProject({
      directory: project,
      apply: true,
      applyStateRoot: stateRoot,
      selfSeal: true,
      seed,
      intensity: "balanced",
    });

    expect(report.integrityCoveragePath).toBeDefined();
    expect(report.apply?.status).toBe("applied");
    // The matrix the run wrote must live next to the hardened artifacts, not
    // only in the private mirror.
    expect(fs.existsSync(join(project, "dist", "integrity-coverage.json"))).toBe(true);
  });

  it("restore removes the promoted matrix with the run's other writes", () => {
    const project = scratch();
    const stateRoot = scratch();
    fs.mkdirSync(join(project, "dist"), { recursive: true });
    fs.writeFileSync(join(project, "dist", "app.cjs"), app);
    fs.writeFileSync(join(project, "dist", "worker.cjs"), app);

    hardenProject({
      directory: project,
      apply: true,
      applyStateRoot: stateRoot,
      selfSeal: true,
      seed,
      intensity: "balanced",
    });
    expect(fs.existsSync(join(project, "dist", "integrity-coverage.json"))).toBe(true);

    const restored = restoreHardenedProject(project, { applyStateRoot: stateRoot });

    expect(restored.status).toBe("restored");
    expect(fs.existsSync(join(project, "dist", "integrity-coverage.json"))).toBe(false);
  });
});