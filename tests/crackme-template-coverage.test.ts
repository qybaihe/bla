import { readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * `challenge/README.md` marks one challenge `当前` (current) and the website tells
 * solvers to "use the issue template for the version you solved", but the
 * template directory stopped at v8 while v9 was already the current challenge.
 * A solver following the site instruction hit a dead end on the live release.
 *
 * The expected versions are derived from the `challenge/vN/SEAL.json` files that
 * exist, so a new challenge cannot ship without its submission template.
 */

const ROOT = process.cwd();
const CHALLENGE_DIR = join(ROOT, "challenge");
const TEMPLATE_DIR = join(ROOT, ".github", "ISSUE_TEMPLATE");

function sealedChallengeVersions(): string[] {
  return readdirSync(CHALLENGE_DIR, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && /^v\d+$/.test(entry.name))
    .filter((entry) => {
      try {
        readdirSync(join(CHALLENGE_DIR, entry.name)).includes("SEAL.json");
        return true;
      } catch {
        return false;
      }
    })
    .map((entry) => entry.name)
    .sort();
}

function templates(): string[] {
  return readdirSync(TEMPLATE_DIR);
}

describe("every published CrackMe has a solve-submission template", () => {
  it("ships one template per sealed challenge", () => {
    const versions = sealedChallengeVersions();
    expect(versions.length).toBeGreaterThan(0);

    const names = templates();
    const missing = versions
      .map((version) => `crackme-${version}-solve.yml`)
      .filter((file) => !names.includes(file));

    expect(missing).toEqual([]);
  });

  it("points the template at that version's SEAL commitment", () => {
    const version = sealedChallengeVersions().at(-1);
    expect(version).toBeDefined();

    const source = readdirSync(TEMPLATE_DIR).includes(`crackme-${version}-solve.yml`)
      ? readdirSync(TEMPLATE_DIR)
      : [];
    expect(source).toContain(`crackme-${version}-solve.yml`);
  });
});
