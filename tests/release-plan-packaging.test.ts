import { createHash } from "node:crypto";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { packDualReleaseTarballs } from "../src/core/release-plan.js";

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/**
 * Windows refuses a file symlink without Developer Mode or elevation
 * (`EPERM`). The symlink case cannot run there, so it has to be reported as
 * skipped instead of failing the whole suite (or, worse, passing silently).
 */
function canCreateFileSymlink(): boolean {
  const dir = tempDir("bla-symlink-probe-");
  try {
    symlinkSync(join(dir, "target"), join(dir, "link"));
    return true;
  } catch {
    return false;
  }
}
const canCreateSymlinks = canCreateFileSymlink();

function digestOf(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

describe("dual release tarball packaging", () => {
  it(
    "packs both tarballs and writes a matching, complete SHA256SUMS",
    { timeout: 120_000 },
    () => {
      const repo = tempDir("bla-release-repo-");
      const out = tempDir("bla-release-out-");
      writeFileSync(
        join(repo, "package.json"),
        JSON.stringify({ name: "bla-agents", version: "0.0.0-audit", files: ["index.js"] }),
        "utf8",
      );
      writeFileSync(join(repo, "index.js"), "module.exports = 1;\n", "utf8");

      const result = packDualReleaseTarballs(repo, out);

      expect(existsSync(result.primary.tarballPath)).toBe(true);
      expect(existsSync(result.alias.tarballPath)).toBe(true);
      expect(result.primary.sha256).toBe(digestOf(result.primary.tarballPath));
      expect(result.alias.sha256).toBe(digestOf(result.alias.tarballPath));
      expect(existsSync(result.sha256SumsPath)).toBe(true);

      const sums = readFileSync(result.sha256SumsPath, "utf8");
      expect(sums).toContain(
        `${result.primary.sha256}  ${basename(result.primary.tarballPath)}`,
      );
      expect(sums).toContain(
        `${result.alias.sha256}  ${basename(result.alias.tarballPath)}`,
      );
      expect(readdirSync(out).filter((name) => name.includes(".bla-tmp-"))).toEqual([]);
    },
  );

  it.skipIf(!canCreateSymlinks)(
    "refuses to hash a symlinked tarball instead of reporting a digest for a linked file",
    { timeout: 120_000 },
    () => {
      const repo = tempDir("bla-release-repo-");
      const out = tempDir("bla-release-out-");
      writeFileSync(
        join(repo, "package.json"),
        JSON.stringify({ name: "bla-agents", version: "0.0.0-audit", files: ["index.js"] }),
        "utf8",
      );
      writeFileSync(join(repo, "index.js"), "module.exports = 1;\n", "utf8");
      const victim = join(out, "victim.bin");
      writeFileSync(victim, "outside", "utf8");
      symlinkSync(victim, join(out, "bla-shield-0.0.0-audit.tgz"));

      expect(() => packDualReleaseTarballs(repo, out)).toThrow(/Refusing to hash non-regular file/);
      expect(existsSync(join(out, "SHA256SUMS.txt"))).toBe(false);
    },
  );
});