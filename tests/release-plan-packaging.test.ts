import { createHash } from "node:crypto";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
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
});