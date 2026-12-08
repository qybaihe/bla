import { execFileSync } from "node:child_process";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { assertSafeChallengeOutDir } from "../scripts/crackme/out-dir.mjs";

/**
 * `--out` reaches `rmSync(outDir, { recursive: true, force: true })` in the
 * CrackMe build, so a typo must not be able to delete the checkout or the home
 * directory.
 */
const REPO_ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));

describe("CrackMe --out guard", () => {
  it("refuses the repository root", () => {
    expect(() => assertSafeChallengeOutDir(REPO_ROOT)).toThrow(/repository root/);
  });

  it("refuses a parent of the repository root", () => {
    expect(() => assertSafeChallengeOutDir(join(REPO_ROOT, ".."))).toThrow(/one of its parents/);
  });

  it("refuses the home directory", () => {
    expect(() => assertSafeChallengeOutDir(homedir())).toThrow(/home directory/);
  });

  it("refuses an empty value", () => {
    expect(() => assertSafeChallengeOutDir("   ")).toThrow(/needs a directory/);
  });

  it("accepts a dedicated challenge output directory", () => {
    const target = join(REPO_ROOT, "challenge", "v9", ".fixture");
    expect(assertSafeChallengeOutDir(target)).toBe(target);
  });

  it("stops a real build before it deletes anything", () => {
    // The v6 build resolves its secrets, then hands --out to hardenChallenge, which
    // refuses before ensureDistBuilt() runs - a fast failure, not a build followed
    // by a wipe.
    let stderr = "";
    let status = 0;
    try {
      execFileSync(
        process.execPath,
        [join(REPO_ROOT, "scripts", "crackme", "build.mjs"), "--fixture", "--out", REPO_ROOT],
        { cwd: REPO_ROOT, stdio: ["ignore", "pipe", "pipe"], encoding: "utf8" },
      );
    } catch (error) {
      const failed = error as { status?: number; stderr?: string };
      status = failed.status ?? 1;
      stderr = failed.stderr ?? "";
    }

    expect(status).not.toBe(0);
    expect(stderr).toMatch(/repository root/);
  }, 60000);
});