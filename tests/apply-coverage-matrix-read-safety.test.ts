import * as fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * Apply promotion re-reads the integrity coverage matrix this run wrote to its
 * staging directory. The read must be bounded and pinned to the file that was
 * checked: a matrix swapped for another file before the open is not staged.
 */
let armed = false;
let swapSource = "";
let swapTarget = "";
let swapped = false;
let throwEaccesOnRead = false;

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return {
    ...actual,
    openSync: (...args: Parameters<typeof actual.openSync>) => {
      const target = String(args[0]);
      if (armed && target.replaceAll("\\", "/").endsWith("/integrity-coverage.json")) {
        armed = false;
        swapped = true;
        swapTarget = target;
        if (throwEaccesOnRead) {
          const err = new Error(`EACCES: permission denied, open '${target}'`) as NodeJS.ErrnoException;
          err.code = "EACCES";
          throw err;
        }
        actual.renameSync(swapSource, target);
      }
      return actual.openSync(...args);
    },
  };
});

import { hardenProject } from "../src/engine/harden.js";

const roots: string[] = [];
function scratch(): string {
  const root = fs.mkdtempSync(join(tmpdir(), "bla-apply-coverage-read-"));
  roots.push(root);
  return root;
}

beforeEach(() => {
  armed = false;
  swapped = false;
  swapSource = "";
  swapTarget = "";
  throwEaccesOnRead = false;
});

afterEach(() => {
  armed = false;
  throwEaccesOnRead = false;
  for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true });
});

const app = "module.exports = 1;\n";

describe("apply promotion reads the coverage matrix through the guarded reader", () => {
  it("does not promote a matrix swapped for another file before the read", () => {
    const project = scratch();
    const stateRoot = scratch();
    fs.writeFileSync(
      join(project, "package.json"),
      JSON.stringify({ name: "coverage-swap", version: "1.0.0", main: "dist/app.cjs" }),
    );
    fs.mkdirSync(join(project, "dist"), { recursive: true });
    fs.writeFileSync(join(project, "dist", "app.cjs"), app);
    fs.writeFileSync(join(project, "dist", "worker.cjs"), app);

    swapSource = join(project, "replacement-matrix.json");
    fs.writeFileSync(
      swapSource,
      JSON.stringify({
        schema: "bla-integrity-coverage/v1",
        nodes: ["dist/app.cjs"],
        edges: { "dist/app.cjs": ["dist/app.cjs"] },
        expectedSha256: { "dist/app.cjs": "0".repeat(64) },
      }),
    );
    armed = true;

    const report = hardenProject({
      directory: project,
      apply: true,
      applyStateRoot: stateRoot,
      selfSeal: true,
      seed: "apply-coverage-matrix-swap",
      intensity: "balanced",
    });

    // The staged matrix was opened through the guarded reader and swapped first.
    expect(swapped).toBe(true);
    expect(swapTarget).toBe(report.integrityCoveragePath);
    expect(report.apply?.status).toBe("applied");
    expect(fs.existsSync(join(project, "dist", "integrity-coverage.json"))).toBe(false);
  });

  it("skips promotion instead of throwing when the staged matrix read fails with EACCES", () => {
    const project = scratch();
    const stateRoot = scratch();
    fs.writeFileSync(
      join(project, "package.json"),
      JSON.stringify({ name: "coverage-eacces", version: "1.0.0", main: "dist/app.cjs" }),
    );
    fs.mkdirSync(join(project, "dist"), { recursive: true });
    fs.writeFileSync(join(project, "dist", "app.cjs"), app);
    fs.writeFileSync(join(project, "dist", "worker.cjs"), app);

    throwEaccesOnRead = true;
    armed = true;

    const report = hardenProject({
      directory: project,
      apply: true,
      applyStateRoot: stateRoot,
      selfSeal: true,
      seed: "apply-coverage-matrix-eacces",
      intensity: "balanced",
    });

    expect(swapped).toBe(true);
    expect(swapTarget).toBe(report.integrityCoveragePath);
    expect(report.apply?.status).toBe("applied");
    expect(fs.existsSync(join(project, "dist", "integrity-coverage.json"))).toBe(false);
  });
});
