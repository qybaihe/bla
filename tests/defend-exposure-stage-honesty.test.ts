import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { defendTarget } from "../src/engine/defender.js";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

describe("defendTarget stage-1 honesty", () => {
  it("warns when the release exposure scan was partial", () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), "bla-defend-stage-partial-"));
    dirs.push(base);
    const input = path.join(base, "app");
    fs.mkdirSync(input);
    fs.writeFileSync(path.join(input, "app.js"), "export const value = 42;\n", "utf8");
    // An unparsable source map is recorded as a limitation, so the exposure scan
    // cannot claim it inspected everything.
    fs.writeFileSync(path.join(input, "app.js.map"), "not json", "utf8");

    const report = defendTarget({
      inputPath: input,
      outputPath: path.join(base, "out"),
      intensity: "stealth",
      seed: "stage-partial-exposure",
    });

    expect(report.releaseExposure?.status).toBe("partial");
    const stage1 = report.stages.find((stage) => stage.stage === "1-release-exposure-scan");
    expect(stage1?.status).toBe("warn");
    expect(stage1?.headline).toMatch(/partial scan/i);
    expect(stage1?.headline).toContain(`${report.releaseExposure?.limitations.length} limitation(s)`);
  });

  it("keeps a complete release exposure scan passing", () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), "bla-defend-stage-complete-"));
    dirs.push(base);
    const input = path.join(base, "app");
    fs.mkdirSync(input);
    fs.writeFileSync(path.join(input, "app.js"), "export const value = 42;\n", "utf8");

    const report = defendTarget({
      inputPath: input,
      outputPath: path.join(base, "out"),
      intensity: "stealth",
      seed: "stage-complete-exposure",
    });

    expect(report.releaseExposure?.status).toBe("complete");
    const stage1 = report.stages.find((stage) => stage.stage === "1-release-exposure-scan");
    expect(stage1?.status).toBe("passed");
    expect(stage1?.headline).not.toMatch(/partial scan/i);
  });

  it("refuses a symlinked directory before creating an output", () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), "bla-defend-stage-"));
    const real = path.join(base, "real");
    fs.mkdirSync(real);
    fs.writeFileSync(path.join(real, "app.js"), "export const value = 42;\n", "utf8");
    const link = path.join(base, "link");
    try {
      fs.symlinkSync(real, link, process.platform === "win32" ? "junction" : "dir");
    } catch {
      return; // symlink/junction creation unavailable on this host
    }
    try {
      expect(() => defendTarget({
        inputPath: link,
        outputPath: path.join(base, "out"),
        intensity: "balanced",
        seed: "stage-honesty-test",
      })).toThrow(/symlink/);
      expect(fs.existsSync(path.join(base, "out"))).toBe(false);
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
    }
  });
});