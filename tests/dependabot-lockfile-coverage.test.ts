import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * `packages/bla-readonly` is a second published package with its own lockfile
 * (and an exact-pinned `esbuild`). The root `dependabot.yml` only lists
 * `directory: "/"`, and the root `package.json` has no `workspaces`, so
 * Dependabot never sees that lockfile: an advisory in its build toolchain would
 * never reach a PR.
 *
 * The expected directories are derived from the lockfiles in the tree, so a new
 * package cannot be added without registering it.
 */

const ROOT = process.cwd();

function lockfileDirectories(): string[] {
  const found: string[] = [];
  const walk = (dir: string, depth: number): void => {
    if (depth > 3) return;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      if (entry.name === "node_modules" || entry.name === ".git") continue;
      const full = join(dir, entry.name);
      if (!statSync(full).isDirectory()) continue;
      try {
        if (readdirSync(full).includes("package-lock.json")) {
          found.push(`/${relative(ROOT, full).split(sep).join("/")}`);
        }
      } catch {
        /* unreadable directory: not a package we can register */
      }
      walk(full, depth + 1);
    }
  };
  if (readdirSync(ROOT).includes("package-lock.json")) found.push("/");
  walk(ROOT, 0);
  return [...new Set(found)].sort();
}

describe("dependabot covers every lockfile in the repository", () => {
  it("registers each package-lock.json directory", () => {
    const directories = lockfileDirectories();
    expect(directories).toContain("/");

    const config = readFileSync(join(ROOT, ".github", "dependabot.yml"), "utf8");
    const missing = directories.filter((dir) => !config.includes(`directory: "${dir}"`));

    expect(missing).toEqual([]);
  });
});
