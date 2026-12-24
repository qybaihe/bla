import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { inspectProductionDebugPosture } from "../src/core/debug-posture.js";
const roots: string[] = [];
afterEach(() => roots.splice(0).forEach((root) => rmSync(root, { recursive: true, force: true })));

/**
 * Regression test for A-12: readDebugConfig must not follow symlinks.
 * openSync without O_NOFOLLOW follows symlinks, allowing an attacker to
 * redirect debug config reads to sensitive files (e.g., /etc/passwd).
 * Adding O_NOFOLLOW causes openSync to throw on symlinks, which is caught
 * and returns undefined (posture = "unknown" instead of potentially exposed).
 */
describe("debug-posture symlink protection (A-12)", () => {
  it("does not follow symlinks for env file path", () => {
    const root = mkdtempSync(join(tmpdir(), "bla-debug-symlink-"));
    roots.push(root);

    // A real sensitive file the symlink could point to
    const sensitiveFile = join(root, "sensitive.txt");
    writeFileSync(sensitiveFile, "SECRET_TOKEN=abc123\n");

    // Symlink pointing to the sensitive file
    const symlinkPath = join(root, ".env.production");
    try {
      symlinkSync(sensitiveFile, symlinkPath, "file");
    } catch {
      // symlinks not permitted on this Windows environment; skip
      return;
    }

    const report = inspectProductionDebugPosture({
      targetDir: root,
      envFilePath: symlinkPath,
    });

    // Symlink must not be followed: posture should be unknown, not exposed
    const envCheck = report.checks.find(
      (c) => c.id === "node-cli-inspector-exposure",
    );
    expect(envCheck?.status).toBe("unknown");
  });

  it("still reads regular files normally", () => {
    const root = mkdtempSync(join(tmpdir(), "bla-debug-regular-"));
    roots.push(root);

    const envPath = join(root, ".env.production");
    writeFileSync(envPath, 'NODE_OPTIONS="--inspect"\n');

    const report = inspectProductionDebugPosture({
      targetDir: root,
      envFilePath: envPath,
    });

    const envCheck = report.checks.find(
      (c) => c.id === "node-cli-inspector-exposure",
    );
    expect(envCheck?.status).toBe("exposed");
  });
});
