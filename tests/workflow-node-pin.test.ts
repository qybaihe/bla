import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * Every workflow in this repository pins its Node version through
 * `actions/setup-node` — except the Website check, which runs
 * `node scripts/verify-website.mjs` on whatever the runner image happens to
 * ship. That script uses modern syntax (`import.meta.dirname`, `realpathSync`),
 * so the gate's Node floor was implicit and could change under it without a
 * diff. Pin it like every other workflow.
 */

const ROOT = process.cwd();
const WORKFLOW_DIR = join(ROOT, ".github", "workflows");

function workflows(): { name: string; source: string }[] {
  return readdirSync(WORKFLOW_DIR)
    .filter((name) => name.endsWith(".yml") || name.endsWith(".yaml"))
    .sort()
    .map((name) => ({ name, source: readFileSync(join(WORKFLOW_DIR, name), "utf8") }));
}

describe("workflows that run node pin their Node version", () => {
  it("uses actions/setup-node wherever a step runs node", () => {
    const offenders = workflows()
      .filter(({ source }) => /^\s*-?\s*run:\s*\|?[\s\S]*?\bnode\s+[./\w]/m.test(source))
      .filter(({ source }) => !source.includes("actions/setup-node"))
      .map(({ name }) => name);

    expect(offenders).toEqual([]);
  });

  it("checks the website on a change to the site-sync tooling", () => {
    const source = readFileSync(join(WORKFLOW_DIR, "website-pages.yml"), "utf8");
    const pullRequestFilter = source.slice(
      source.indexOf("pull_request:"),
      source.indexOf("workflow_dispatch:"),
    );

    expect(pullRequestFilter).toContain("scripts/sync-site.mjs");
    expect(pullRequestFilter).toContain(".github/workflows/website-pages.yml");
  });
});
