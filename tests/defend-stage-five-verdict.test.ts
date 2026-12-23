import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { defendTarget } from "../src/engine/defender.js";
import * as verifier from "../src/engine/verifier.js";

const dirs: string[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("defender attestation stage honesty", () => {
  it("marks stage 5 warn when structural verification failed", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-defend-stage5-"));
    dirs.push(dir);
    const inputPath = join(dir, "app.js");
    writeFileSync(inputPath, "export const answer = 42;\n", "utf8");

    const original = verifier.verifyTarget;
    vi.spyOn(verifier, "verifyTarget").mockImplementation((...args) => ({
      ...original(...args),
      overallPassed: false,
    }));

    const report = defendTarget({
      inputPath,
      intensity: "stealth",
      seed: "defend-stage5",
      emitManifest: true,
    });

    expect(report.manifestPath).toBeDefined();
    expect(report.verification.overallPassed).toBe(false);
    expect(report.stages.find((s) => s.stage.startsWith("4-"))?.status).toBe("warn");
    const stage5 = report.stages.find((s) => s.stage.startsWith("5-"));
    expect(stage5?.status).toBe("warn");
    expect(stage5?.headline).toMatch(/verification failed/i);
  });
});
