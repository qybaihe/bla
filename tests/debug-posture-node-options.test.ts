import { afterEach, describe, expect, it } from "vitest";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspectProductionDebugPosture } from "../src/core/debug-posture.js";

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("debug-posture NODE_OPTIONS detection", () => {
  it("flags NODE_OPTIONS=--inspect in package.json scripts", () => {
    const dir = tempDir("bla-debug-posture-");
    mkdirSync(dir, { recursive: true });
    writeFileSync(
      join(dir, "package.json"),
      JSON.stringify({ name: "fixture", scripts: { start: "NODE_OPTIONS=--inspect=5858 node index.js" } }),
    );

    const posture = inspectProductionDebugPosture({ targetDir: dir });
    const nodeCheck = posture.checks.find((c) => c.id === "node-cli-inspector-exposure");
    expect(nodeCheck).toBeDefined();
    expect(nodeCheck.status).toBe("exposed");
    expect(nodeCheck.observedConfig).toContain("NODE_OPTIONS=--inspect");
  });

  it("flags NODE_OPTIONS=--inspect in .env.production", () => {
    const dir = tempDir("bla-debug-posture-");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, ".env.production"), "NODE_OPTIONS=--inspect=5858\n");

    const posture = inspectProductionDebugPosture({ targetDir: dir });
    const nodeCheck = posture.checks.find((c) => c.id === "node-cli-inspector-exposure");
    expect(nodeCheck).toBeDefined();
    expect(nodeCheck.status).toBe("exposed");
  });
});
