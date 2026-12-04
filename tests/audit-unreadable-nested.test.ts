import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { auditTarget } from "../src/engine/auditor.js";

// A permission error cannot be produced portably (chmod 000 is ignored on Windows
// and by root), so inject one read failure for a single path and pass everything
// else through to the real filesystem.
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const readFileSync = ((path: Parameters<typeof actual.readFileSync>[0], ...rest: unknown[]) => {
    if (String(path).endsWith("locked.js")) {
      throw Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" });
    }
    return (actual.readFileSync as (...args: unknown[]) => unknown)(path, ...rest);
  }) as typeof actual.readFileSync;
  return { ...actual, readFileSync };
});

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

  it("names a JavaScript file it could not read instead of failing the whole audit", () => {
    const dir = scratch();
    writeFileSync(join(dir, "app.js"), "export const answer = 42;\n", "utf8");
    writeFileSync(join(dir, "locked.js"), "export const secret = 7;\n", "utf8");

    const report = auditTarget(dir);

    expect(report.unreadableFiles).toEqual(["locked.js"]);
    expect(report.reaSimulation.parseStatus).toBe("partial");
    // The readable sibling was still read and counted.
    expect(report.byteSize).toBeGreaterThan(0);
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
