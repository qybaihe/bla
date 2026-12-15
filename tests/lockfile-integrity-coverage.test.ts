import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * A lockfile is the supply-chain pin: `npm ci` is only as trustworthy as the
 * registry artifact digest it can verify. An entry without `resolved` and
 * `integrity` is resolved by name@version with nothing to compare the
 * downloaded tarball against, so a swapped registry artifact installs cleanly.
 *
 * The root lockfile lost those pins for 62 of its 144 packages (the regression
 * entered with the Vitest 5 lockfile regeneration), while
 * `packages/bla-readonly/package-lock.json` kept them for every entry. This
 * guard makes the difference impossible to reintroduce silently.
 */

const ROOT = process.cwd();

function lockfilePaths(): string[] {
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
      // Only tracked project directories can hold a lockfile that ships.
      if (["node_modules", ".git", "target", "dist", "coverage"].includes(entry.name)) continue;
      const full = join(dir, entry.name);
      try {
        if (statSync(full).isDirectory()) {
          if (readdirSync(full).includes("package-lock.json")) {
            found.push(`/${relative(ROOT, full).split(sep).join("/")}/package-lock.json`);
          }
          walk(full, depth + 1);
        }
      } catch {
        /* unreadable directory: not a lockfile we can read */
      }
    }
  };
  if (readdirSync(ROOT).includes("package-lock.json")) found.push("/package-lock.json");
  walk(ROOT, 0);
  return found.sort();
}

interface LockEntry {
  readonly version?: string;
  readonly resolved?: string;
  readonly integrity?: string;
  readonly link?: boolean;
}

describe("lockfiles pin every registry artifact", () => {
  it("keeps resolved and integrity for every installed package", () => {
    const paths = lockfilePaths();
    expect(paths.length).toBeGreaterThan(0);

    const unpinned: string[] = [];
    for (const rel of paths) {
      const lock = JSON.parse(readFileSync(join(ROOT, rel), "utf8")) as {
        readonly packages?: Record<string, LockEntry>;
      };
      for (const [name, meta] of Object.entries(lock.packages ?? {})) {
        if (name === "" || meta.link === true) continue;
        if (typeof meta.resolved !== "string" || typeof meta.integrity !== "string") {
          unpinned.push(`${rel} → ${name}@${meta.version ?? "?"}`);
        }
      }
    }

    expect(unpinned).toEqual([]);
  });
});
