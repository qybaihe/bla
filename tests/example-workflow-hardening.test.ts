import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * `examples/github-actions-defend.yml` is the snippet users copy into their own
 * pipelines. It declared no `permissions:` block, so the job inherits whatever
 * the repository default token grants while it downloads and runs a package, and
 * it pinned `setup-node` to an older commit than every first-party workflow.
 *
 * Dependabot's github-actions ecosystem only walks `.github/workflows`, so that
 * pin would never have been bumped, and `tests/workflow-hardening.test.ts` only
 * reads the same directory, so nothing enforced either rule on the file most
 * users actually read.
 */

const ROOT = process.cwd();
const EXAMPLE = join(ROOT, "examples", "github-actions-defend.yml");

function usesPins(source: string): Map<string, string> {
  const pins = new Map<string, string>();
  for (const match of source.matchAll(/uses:\s*([\w.-]+\/[\w.-]+)@([0-9a-f]{40})/g)) {
    pins.set(match[1]!, match[2]!);
  }
  return pins;
}

describe("the shipped workflow example follows the repository's own rules", () => {
  it("declares least-privilege permissions", () => {
    const source = readFileSync(EXAMPLE, "utf8");

    expect(source).toMatch(/^permissions:/m);
    expect(source).toMatch(/^\s+contents:\s*read\s*$/m);
  });

  it("pins each action to the same commit the first-party workflows use", () => {
    const example = usesPins(readFileSync(EXAMPLE, "utf8"));
    const ci = usesPins(readFileSync(join(ROOT, ".github", "workflows", "ci.yml"), "utf8"));

    const drifted = [...example.entries()]
      .filter(([action, sha]) => ci.has(action) && ci.get(action) !== sha)
      .map(([action]) => action);

    expect(drifted).toEqual([]);
  });

  it("does not run package install scripts from a downloaded tarball", () => {
    const source = readFileSync(EXAMPLE, "utf8");

    expect(source).toContain("--ignore-scripts");
  });

  it("does not persist the checkout token into git config", () => {
    const source = readFileSync(EXAMPLE, "utf8");
    const lines = source.split(/\r?\n/);
    const start = lines.findIndex((line) => line.includes("- uses: actions/checkout@"));
    expect(start).toBeGreaterThanOrEqual(0);
    const checkoutStep = lines.slice(start, start + 6).join("\n");

    expect(checkoutStep).toMatch(/with:\s*\n\s+persist-credentials:\s*false/);
  });
});
