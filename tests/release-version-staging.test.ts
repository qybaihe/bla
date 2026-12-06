import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * `npm version` runs the `version` lifecycle script, which rewrites every place
 * the release version appears and then must stage all of them: the tag it
 * creates has to satisfy `tests/version-claims-drift.test.ts` in the commit it
 * points at. Staging one file left the rest behind, so `npm run release:patch`
 * pushed a tag the release workflow then rejected.
 *
 * The expected surface list is derived from `scripts/sync-version.mjs` itself,
 * not restated here, so a new surface cannot be forgotten twice.
 */

const ROOT = process.cwd();
const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as {
  scripts: Record<string, string>;
};

const PATH_RE = /["']([A-Za-z0-9_.\-/]+\.(?:json|md|ts|mjs|yml|yaml|html))["']/g;

function syncVersionSurfaces(): string[] {
  const source = readFileSync(join(ROOT, "scripts", "sync-version.mjs"), "utf8");
  return [
    ...new Set(
      [...source.matchAll(PATH_RE)]
        .map((match) => match[1]!)
        .filter((path) => !path.startsWith("node:") && !path.includes("..") && existsSync(join(ROOT, path))),
    ),
  ].sort();
}

function stagedTargets(script: string): string[] {
  const index = script.indexOf("git add");
  if (index < 0) return [];
  return script
    .slice(index + "git add".length)
    .trim()
    .split(/\s+/)
    .filter((token) => token.length > 0);
}

describe("the npm version script stages every release surface", () => {
  it("stages each file sync-version rewrites", () => {
    const surfaces = syncVersionSurfaces();
    expect(surfaces.length).toBeGreaterThan(5);

    const staged = stagedTargets(pkg.scripts.version ?? "");
    const missing = surfaces.filter(
      (path) => !staged.some((target) => path === target || path.startsWith(`${target}/`)),
    );

    expect(missing).toEqual([]);
  });
});
