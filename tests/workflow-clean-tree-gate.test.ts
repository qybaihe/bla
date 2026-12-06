import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * `npm run build` begins with `node scripts/sync-version.mjs`, which rewrites the
 * version surfaces in the working tree. `tests/version-claims-drift.test.ts`
 * then reads those same files, so it observes the repaired tree and cannot fail
 * for a commit that bumped `package.json` without regenerating them.
 *
 * The check only means something if the tree is compared with HEAD after the
 * build. Both the CI job and the release job must do that, otherwise a tag can
 * be published from a commit whose checked-in docs, seals and plugin manifests
 * are one release behind.
 */

const ROOT = process.cwd();

function workflow(name: string): string {
  return readFileSync(join(ROOT, ".github", "workflows", name), "utf8");
}

describe("the build is asserted to leave the tree unchanged", () => {
  it.each(["ci.yml", "release.yml"])("compares the tree with HEAD after the build in %s", (name) => {
    const source = workflow(name);
    const build = source.indexOf("npm run build");
    const gate = source.indexOf("git diff --exit-code");

    expect(build).toBeGreaterThanOrEqual(0);
    expect(gate).toBeGreaterThan(build);
  });
});
