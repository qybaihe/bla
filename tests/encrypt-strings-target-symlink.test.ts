import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { encryptStrings } from "../src/engine/encrypt-strings.js";

const dirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function canSymlink(): boolean {
  const probe = tempDir("bla-enc-symlink-probe-");
  try {
    symlinkSync(join(probe, "missing"), join(probe, "link"));
    return true;
  } catch {
    return false;
  }
}

describe("encrypt-strings target discovery", () => {
  it.skipIf(!canSymlink())("does not rewrite a top-level symlinked target or its victim", () => {
    const project = tempDir("bla-enc-symlink-project-");
    const outside = tempDir("bla-enc-symlink-outside-");
    const victim = join(outside, "license.cjs");
    const original = 'module.exports.flag = "FLAG{symlink_target_must_survive}";\n';
    writeFileSync(victim, original, "utf8");
    symlinkSync(victim, join(project, "license.cjs"));

    const report = encryptStrings({ path: project, seed: "enc-symlink-seed" });

    expect(report.status).toBe("noop");
    expect(report.totalEncrypted).toBe(0);
    expect(readFileSync(victim, "utf8")).toBe(original);
  });

  it("still encrypts a regular top-level target", () => {
    const project = tempDir("bla-enc-regular-project-");
    const target = join(project, "license.cjs");
    writeFileSync(target, 'module.exports.flag = "FLAG{regular_top_level_target}";\n', "utf8");

    const report = encryptStrings({ path: project, seed: "enc-regular-seed" });

    expect(report.status).toBe("ok");
    expect(report.totalEncrypted).toBeGreaterThan(0);
    expect(readFileSync(target, "utf8")).not.toContain("FLAG{regular_top_level_target}");
  });
});
