import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { inspectProductionDebugPosture } from "../src/core/debug-posture.js";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function withPackage(scripts: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-debug-posture-node-options-"));
  dirs.push(dir);
  writeFileSync(join(dir, "package.json"), JSON.stringify({ scripts }));
  return dir;
}

describe("debug-posture NODE_OPTIONS inspector detection", () => {
  it("flags NODE_OPTIONS=--inspect in a package.json script", () => {
    const dir = withPackage({ start: "NODE_OPTIONS=--inspect node app.js" });
    const report = inspectProductionDebugPosture({ targetDir: dir });
    const node = report.checks.find((c) => c.id === "node-cli-inspector-exposure");
    expect(node?.status).toBe("exposed");
    expect(node?.observedConfig).toContain("NODE_OPTIONS=--inspect");
  });

  it("flags cross-env NODE_OPTIONS=--inspect-brk=9229 in a script", () => {
    const dir = withPackage({ start: "cross-env NODE_OPTIONS=--inspect-brk=9229 node app.js" });
    const report = inspectProductionDebugPosture({ targetDir: dir });
    const node = report.checks.find((c) => c.id === "node-cli-inspector-exposure");
    expect(node?.status).toBe("exposed");
  });

  it("keeps an ordinary start script not-observed", () => {
    const dir = withPackage({ start: "node app.js" });
    const report = inspectProductionDebugPosture({ targetDir: dir });
    const node = report.checks.find((c) => c.id === "node-cli-inspector-exposure");
    expect(node?.status).toBe("not-observed");
  });
});
