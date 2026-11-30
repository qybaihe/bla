import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { auditTarget } from "../src/engine/auditor.js";

const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-audit-nested-"));
  tempDirs.push(dir);
  return dir;
}

describe("directory audit completeness", () => {
  it("names a nested artifact it could not audit instead of reporting complete", () => {
    const dir = scratch();
    writeFileSync(join(dir, "app.js"), "export const answer = 42;\n", "utf8");
    // A format the auditor recognises by extension but cannot parse.
    writeFileSync(join(dir, "broken.asar"), Buffer.from("not-an-asar"), "utf8");

    const report = auditTarget(dir);

    expect(report.unreadableFiles).toEqual(["broken.asar"]);
    expect(report.reaSimulation.parseStatus).toBe("partial");
  });

  it("still reports complete when every nested artifact was audited", () => {
    const dir = scratch();
    writeFileSync(join(dir, "app.js"), "export const answer = 42;\n", "utf8");

    const report = auditTarget(dir);

    expect(report.unreadableFiles).toBeUndefined();
    expect(report.reaSimulation.parseStatus).toBe("complete");
  });

  it("keeps project-relative locations for same-named nested JavaScript files", () => {
    const dir = scratch();
    mkdirSync(join(dir, "a"));
    mkdirSync(join(dir, "b"));
    writeFileSync(join(dir, "a", "util.js"), "function alpha() { return 1; }\n", "utf8");
    writeFileSync(join(dir, "b", "util.js"), "function beta() { return 2; }\n", "utf8");

    const report = auditTarget(dir);
    const locations = report.exposedItems
      .filter((item) => item.kind === "function")
      .map((item) => item.location)
      .sort();

    expect(locations).toEqual(["a/util.js:1", "b/util.js:1"]);
  });
});
