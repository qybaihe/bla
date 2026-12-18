import * as fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { hardenProject, restoreHardenedProject } from "../src/engine/harden.js";
import { verifyTarget } from "../src/engine/verifier.js";

/**
 * `apply` promotes the run's own writes over the build output. The integrity
 * coverage matrix is one of those writes: `bla verify` and the
 * `integrity-coverage` gate read it from beside the artifact. Its node keys
 * are relative to the mirror root, so promotion must re-key them relative to
 * the promoted build root (or keep them as-is when hardening `dist` directly).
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

function put(root: string, rel: string, content: string): void {
  const full = join(root, rel);
  fs.mkdirSync(join(full, ".."), { recursive: true });
  fs.writeFileSync(full, content);
}

function writeManifest(project: string, main: string): void {
  put(project, "package.json", JSON.stringify({ name: "coverage-fixture", version: "1.0.0", main }));
}

describe("apply promotes the integrity coverage matrix", () => {
  it("puts the matrix in the build output so the hardened tree carries its own evidence", () => {
    const project = scratch();
    const stateRoot = scratch();
    writeManifest(project, "dist/app.cjs");
    put(project, "dist/app.cjs", app);
    put(project, "dist/worker.cjs", app);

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
    expect(fs.existsSync(join(project, "dist", "integrity-coverage.json"))).toBe(true);
    expect(
      verifyTarget(join(project, "dist", "app.cjs"), undefined, { autoDetectBindings: true }).overallPassed,
    ).toBe(true);
  });

  it("restore removes the promoted matrix with the run's other writes", () => {
    const project = scratch();
    const stateRoot = scratch();
    writeManifest(project, "dist/app.cjs");
    put(project, "dist/app.cjs", app);
    put(project, "dist/worker.cjs", app);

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

  it("re-keys nested dist artifacts relative to dist so offline verification resolves them", () => {
    const project = scratch();
    const stateRoot = scratch();
    writeManifest(project, "dist/a.cjs");
    put(project, "dist/a.cjs", "module.exports = require('./sub/b.cjs');\n");
    put(project, "dist/sub/b.cjs", "module.exports = 2;\n");

    const report = hardenProject({
      directory: project,
      apply: true,
      applyStateRoot: stateRoot,
      selfSeal: true,
      seed,
      intensity: "balanced",
    });

    expect(report.apply?.status).toBe("applied");
    const matrix = JSON.parse(fs.readFileSync(join(project, "dist", "integrity-coverage.json"), "utf8")) as {
      readonly nodes: readonly string[];
      readonly expectedSha256: Readonly<Record<string, string>>;
    };
    expect(Object.keys(matrix.expectedSha256).sort()).toEqual([
      "a.cjs",
      "a.cjs#site0",
      "a.cjs#site1",
      "sub/b.cjs",
    ]);
    expect(
      verifyTarget(join(project, "dist", "a.cjs"), undefined, { autoDetectBindings: true }).overallPassed,
    ).toBe(true);
    expect(
      verifyTarget(join(project, "dist", "sub", "b.cjs"), undefined, { autoDetectBindings: true }).overallPassed,
    ).toBe(true);
  });

  it("promotes the matrix at the root when hardening the build directory directly", () => {
    const project = scratch();
    const stateRoot = scratch();
    writeManifest(project, "dist/app.cjs");
    put(project, "dist/app.cjs", app);
    put(project, "dist/worker.cjs", "module.exports = 2;\n");

    const report = hardenProject({
      directory: join(project, "dist"),
      apply: true,
      applyStateRoot: stateRoot,
      selfSeal: true,
      seed,
      intensity: "balanced",
    });

    expect(report.apply?.status).toBe("applied");
    expect(report.overallSuccess).toBe(true);
    expect(fs.existsSync(join(project, "dist", "integrity-coverage.json"))).toBe(true);
    expect(
      verifyTarget(join(project, "dist", "app.cjs"), undefined, { autoDetectBindings: true }).overallPassed,
    ).toBe(true);
  });

  it("does not write an unresolvable matrix when pinned nodes span multiple build roots", () => {
    const project = scratch();
    const stateRoot = scratch();
    writeManifest(project, "dist/a.cjs");
    put(project, "dist/a.cjs", "require('../build/b.cjs'); module.exports = 1;\n");
    put(project, "build/b.cjs", "module.exports = 2;\n");

    const report = hardenProject({
      directory: project,
      apply: true,
      applyStateRoot: stateRoot,
      selfSeal: true,
      seed,
      intensity: "balanced",
    });

    expect(report.apply?.status).toBe("applied");
    expect(fs.existsSync(join(project, "dist", "integrity-coverage.json"))).toBe(false);
    expect(fs.existsSync(join(project, "build", "integrity-coverage.json"))).toBe(false);
    expect(
      verifyTarget(join(project, "dist", "a.cjs"), undefined, { autoDetectBindings: true }).overallPassed,
    ).toBe(true);
    expect(
      verifyTarget(join(project, "build", "b.cjs"), undefined, { autoDetectBindings: true }).overallPassed,
    ).toBe(true);
  });

  it("restores a pre-existing matrix byte-identically and keeps backups when the matrix was modified", () => {
    const project = scratch();
    const stateRoot = scratch();
    writeManifest(project, "dist/app.cjs");
    put(project, "dist/app.cjs", app);
    put(project, "dist/worker.cjs", "module.exports = 2;\n");
    const originalMatrix = `${JSON.stringify({ schema: "bla-integrity-coverage/v1", nodes: ["custom"], edges: {}, expectedSha256: {} }, null, 2)}\n`;
    put(project, "dist/integrity-coverage.json", originalMatrix);

    const applied = hardenProject({
      directory: project,
      apply: true,
      applyStateRoot: stateRoot,
      selfSeal: true,
      seed,
      intensity: "balanced",
    });
    expect(applied.apply?.status).toBe("applied");
    expect(applied.apply?.applied).toContain("dist/integrity-coverage.json");
    expect(fs.readFileSync(join(project, "dist", "integrity-coverage.json"), "utf8")).not.toBe(originalMatrix);

    const restored = restoreHardenedProject(project, { applyStateRoot: stateRoot });
    expect(restored.status).toBe("restored");
    expect(restored.restored).toContain("dist/integrity-coverage.json");
    expect(fs.readFileSync(join(project, "dist", "integrity-coverage.json"), "utf8")).toBe(originalMatrix);

    const modifiedProject = scratch();
    const modifiedState = scratch();
    writeManifest(modifiedProject, "dist/app.cjs");
    put(modifiedProject, "dist/app.cjs", app);
    put(modifiedProject, "dist/worker.cjs", "module.exports = 2;\n");
    hardenProject({
      directory: modifiedProject,
      apply: true,
      applyStateRoot: modifiedState,
      selfSeal: true,
      seed,
      intensity: "balanced",
    });
    put(modifiedProject, "dist/integrity-coverage.json", '{"edited":true}\n');

    const partial = restoreHardenedProject(modifiedProject, { applyStateRoot: modifiedState });
    expect(partial.status).toBe("restored");
    expect(partial.skippedModified).toEqual(["dist/integrity-coverage.json"]);
    expect(partial.backupsKept).toBe(true);
  });
});
