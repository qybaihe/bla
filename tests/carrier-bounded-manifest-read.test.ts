import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { resolveNodePackageModuleType } from "../src/shields/javascript/node-runtime-carrier.js";

const tempDirs: string[] = [];
function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-carrier-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("JS carrier resolves an ancestor package.json without slurping it", () => {
  it("treats an oversized ancestor manifest as unreadable instead of reading it whole", () => {
    const root = createTempDir();
    const entry = join(root, "a", "b", "entry.js");
    mkdirSync(join(root, "a", "b"), { recursive: true });
    writeFileSync(entry, "export const x = 1;\n", "utf8");
    writeFileSync(
      join(root, "package.json"),
      JSON.stringify({ type: "module", padding: "x".repeat(2 * 1024 * 1024) }),
      "utf8",
    );

    expect(resolveNodePackageModuleType(entry)).toBeUndefined();
  });

  it("still reads a normal ancestor manifest", () => {
    const root = createTempDir();
    const entry = join(root, "a", "entry.js");
    mkdirSync(join(root, "a"), { recursive: true });
    writeFileSync(entry, "export const x = 1;\n", "utf8");
    writeFileSync(join(root, "package.json"), JSON.stringify({ type: "module" }), "utf8");

    expect(resolveNodePackageModuleType(entry)).toBe("module");
  });

  it("treats a directory named package.json as not a manifest", () => {
    const root = createTempDir();
    const entry = join(root, "a", "entry.js");
    mkdirSync(join(root, "a"), { recursive: true });
    mkdirSync(join(root, "package.json"));
    writeFileSync(entry, "export const x = 1;\n", "utf8");

    expect(resolveNodePackageModuleType(entry)).toBeUndefined();
  });

  it.skipIf(process.platform === "win32")("returns immediately for a FIFO named package.json", () => {
    const root = createTempDir();
    const entry = join(root, "a", "entry.js");
    mkdirSync(join(root, "a"), { recursive: true });
    writeFileSync(entry, "export const x = 1;\n", "utf8");
    const made = spawnSync("mkfifo", [join(root, "package.json")]);
    if (made.status !== 0) return;

    const started = Date.now();
    expect(resolveNodePackageModuleType(entry)).toBeUndefined();
    expect(Date.now() - started).toBeLessThan(1000);
  });
});
