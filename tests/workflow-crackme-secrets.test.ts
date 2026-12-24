import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * `npm run crackme:seal` chains v6, v7, v8 **and** v9 seal scripts, and each one
 * silently degrades to a log NOTE when its secrets are absent. v9 is the current
 * challenge (`challenge/README.md`), but the CI step only bound the v6/v7/v8
 * secrets, so the live challenge's byte-for-byte rebuild has never been proven
 * on a push — a skipped check behind a green tick.
 *
 * The expected names are derived from the seal scripts themselves so a new
 * challenge cannot be added to the chain without its secrets being bound.
 */

const ROOT = process.cwd();

function secretNamesTheSealScriptsRead(): string[] {
  const dir = join(ROOT, "scripts", "crackme");
  const names = new Set<string>();
  for (const file of readdirSync(dir).filter((name) => name.endsWith(".mjs"))) {
    const source = readFileSync(join(dir, file), "utf8");
    for (const match of source.matchAll(/process\.env\.(CRACKME_V\d+_(?:KEY|FLAG|CERT))/g)) {
      names.add(match[1]!);
    }
  }
  return [...names].sort();
}

function stepBlockContaining(source: string, needle: string): string {
  const lines = source.split(/\r?\n/);
  const blocks: string[][] = [];
  let current: string[] | null = null;
  for (const line of lines) {
    if (/^\s*-\s+(?:name|uses|run):/.test(line)) {
      if (current !== null) blocks.push(current);
      current = [line];
    } else if (current !== null) {
      current.push(line);
    }
  }
  if (current !== null) blocks.push(current);
  const block = blocks.find((b) => b.join("\n").includes(needle));
  expect(block, `step containing ${needle}`).toBeDefined();
  return block!.join("\n");
}

describe("the CrackMe release-reproduction step binds every secret it reads", () => {
  it("only exposes the prize secrets to a push on main", () => {
    const ci = readFileSync(join(ROOT, ".github", "workflows", "ci.yml"), "utf8");
    const secretStep = stepBlockContaining(ci, "secrets.CRACKME_V6_KEY");
    // A workflow_dispatch run can select any branch, and the step runs
    // branch-controlled scripts against these secrets. Keep it on main pushes.
    expect(secretStep).toContain("github.event_name == 'push'");
    expect(secretStep).toContain("github.ref == 'refs/heads/main'");
    expect(secretStep).not.toContain("github.event_name != 'pull_request'");
  });

  it("binds each CRACKME_* secret the chained seal scripts require", () => {
    const required = secretNamesTheSealScriptsRead();
    expect(required.length).toBeGreaterThan(0);

    const ci = readFileSync(join(ROOT, ".github", "workflows", "ci.yml"), "utf8");
    const missing = required.filter((name) => !new RegExp(`^\\s+${name}:`, "m").test(ci));

    expect(missing).toEqual([]);
  });
});
