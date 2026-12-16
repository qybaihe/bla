import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { assertSafeChallengeOutDir } from "../scripts/crackme/out-dir.mjs";

/**
 * The CrackMe build deletes `--out` with `rmSync(recursive)`. The guard checks
 * the lexical path against the repository root, home, cwd, and filesystem root,
 * but a symlink/junction inside `--out` makes that lexical path describe a
 * different directory than the one the delete reaches. The guard must resolve
 * the physical path before running the same protected-path checks.
 */
const REPO_ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function makeLink(target: string, linkPath: string): boolean {
  try {
    symlinkSync(target, linkPath, process.platform === "win32" ? "junction" : "dir");
    return true;
  } catch {
    return false;
  }
}

describe("CrackMe --out guard resolves symlinks before admitting a path", () => {
  it("refuses an output path whose existing prefix is a symlink into a protected directory", () => {
    const base = mkdtempSync(join(tmpdir(), "bla-crackme-link-"));
    tempDirs.push(base);
    const victim = join(base, "victim");
    mkdirSync(join(victim, "nested"), { recursive: true });
    writeFileSync(join(victim, "nested", "keep.txt"), "keep", "utf8");
    const link = join(base, "link");
    if (!makeLink(victim, link)) return;

    // Lexically `base/link/nested` is a harmless temp path; physically it is
    // `victim/nested`. The guard must not admit a path that reaches its target
    // through a symlink/junction, because rmSync would delete the real folder.
    expect(() => assertSafeChallengeOutDir(join(link, "nested"))).toThrow(/symbolic link/i);
  });

  it("refuses a symlink whose physical target is the repository root", () => {
    const base = mkdtempSync(join(tmpdir(), "bla-crackme-link-repo-"));
    tempDirs.push(base);
    const link = join(base, "repo-link");
    if (!makeLink(REPO_ROOT, link)) return;

    expect(() => assertSafeChallengeOutDir(link)).toThrow(/repository root|symbolic link/i);
  });
});
