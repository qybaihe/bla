import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { assertSafeChallengeOutDir, resolveOutArg } from "../scripts/crackme/out-dir.mjs";

/**
 * `--out` reaches `rmSync(outDir, { recursive: true, force: true })` in the
 * CrackMe build, so a typo must not be able to delete the checkout or the home
 * directory.
 */
const REPO_ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const tempDirs: string[] = [];

afterEach(() => {
  vi.unstubAllEnvs();
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("CrackMe --out guard", () => {
  it("refuses the repository root", () => {
    expect(() => assertSafeChallengeOutDir(REPO_ROOT)).toThrow(/repository root/);
  });

  it("refuses a parent of the repository root", () => {
    expect(() => assertSafeChallengeOutDir(join(REPO_ROOT, ".."))).toThrow(/one of its parents/);
  });

  it("refuses the home directory", () => {
    // On GitHub-hosted Linux runners HOME is /home/runner, an ancestor of the
    // checkout (/home/runner/work/bla/bla), so an unstubbed homedir() would trip
    // the repository-ancestor check instead of the home-directory check.
    const fakeHome = mkdtempSync(join(tmpdir(), "bla-crackme-home-"));
    tempDirs.push(fakeHome);
    vi.stubEnv("HOME", fakeHome);
    vi.stubEnv("USERPROFILE", fakeHome);

    expect(homedir()).toBe(fakeHome);
    expect(() => assertSafeChallengeOutDir(fakeHome)).toThrow(/home directory/);
  });

  it("still refuses the real home directory", () => {
    const realHome = homedir();
    const rel = relative(realHome, REPO_ROOT);
    const containsCheckout =
      rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
    expect(() => assertSafeChallengeOutDir(realHome)).toThrow(
      containsCheckout ? /repository root/ : /home directory/,
    );
  });

  it("refuses an empty value", () => {
    expect(() => assertSafeChallengeOutDir("   ")).toThrow(/needs a directory/);
  });

  it("accepts a dedicated challenge output directory", () => {
    const target = join(REPO_ROOT, "challenge", "v9", ".fixture");
    expect(assertSafeChallengeOutDir(target)).toBe(target);
  });

  it("resolveOutArg names a missing --out value instead of feeding undefined to resolve()", () => {
    expect(resolveOutArg(["--fixture"])).toBeUndefined();
    expect(resolveOutArg(["--fixture", "--out", "some/dir"])).toBe("some/dir");
    expect(() => resolveOutArg(["--fixture", "--out"])).toThrow(/needs a directory/);
    expect(() => resolveOutArg(["--out", "--fixture"])).toThrow(/needs a directory/);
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