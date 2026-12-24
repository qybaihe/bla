import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const WORKFLOW_DIR = join(process.cwd(), ".github", "workflows");
const workflows = readdirSync(WORKFLOW_DIR)
  .filter((name) => name.endsWith(".yml") || name.endsWith(".yaml"))
  .sort();

const read = (name: string): string => readFileSync(join(WORKFLOW_DIR, name), "utf8");

/**
 * Split a workflow into step blocks (a line starting `- name:`/`- uses:`/`- run:`
 * opens one). Crude on purpose: it is enough to attribute a `secrets.` reference
 * to the step that would carry it.
 */
function stepBlocks(text: string): string[][] {
  const blocks: string[][] = [];
  let current: string[] | null = null;
  for (const line of text.split(/\r?\n/)) {
    if (/^\s*-\s+(?:name|uses|run):/.test(line)) {
      if (current !== null) blocks.push(current);
      current = [line];
      continue;
    }
    if (current !== null) current.push(line);
  }
  if (current !== null) blocks.push(current);
  return blocks;
}

describe("workflow hardening", () => {
  it("checks every workflow in the repository", () => {
    expect(workflows.length).toBeGreaterThanOrEqual(5);
    expect(workflows).toContain("ci.yml");
    expect(workflows).toContain("release.yml");
  });

  it.each(workflows)("%s pins every action to a commit SHA", (name) => {
    const refs = [...read(name).matchAll(/^\s*(?:-\s+)?uses:\s*(\S+)/gm)]
      .map((match) => match[1]!)
      // A local action (`uses: ./.github/actions/x`) has no ref to pin.
      .filter((ref) => !ref.startsWith("./"));
    expect(refs.length).toBeGreaterThan(0);
    for (const ref of refs) {
      expect(ref, `${name} uses ${ref}`).toMatch(/@[0-9a-f]{40}$/);
    }
  });

  it.each(workflows)("%s declares an explicit permissions block", (name) => {
    // Top-level or per-job; either way the token scope is stated.
    expect(read(name)).toMatch(/^\s*permissions:/m);
  });

  it.each(workflows)("%s uses no privilege-escalating trigger", (name) => {
    expect(read(name)).not.toMatch(/pull_request_target|workflow_run|issue_comment/);
  });

  it.each(workflows)("%s keeps repository secrets out of pull_request-reachable steps", (name) => {
    const text = read(name);
    if (!/^\s{2}pull_request:/m.test(text)) return;
    // On `pull_request` the checked-out `package.json` and `scripts/**` belong to
    // the pull request, so a step that runs them must not also carry a secret:
    // any code in that chain can read `process.env` and print the value encoded,
    // which defeats log masking.
    for (const block of stepBlocks(text)) {
      const body = block.join("\n");
      if (!body.includes("secrets.")) continue;
      expect(body, `${name}: a pull_request-reachable step reads a repository secret`).toMatch(
        /github\.event_name\s*!=\s*'pull_request'|github\.event_name\s*==\s*'push'\s*&&\s*github\.ref\s*==\s*'refs\/heads\/main'/,
      );
    }
  });

  it("release.yml only allows workflow_dispatch from main", () => {
    // A dispatch from another branch would run the publish job with that
    // branch's package.json and scripts, and can create the release tag at
    // that branch's HEAD. Tag pushes still trigger releases normally.
    const release = read("release.yml");
    const [build] = release.split(/^  publish:$/m);
    expect(build).toMatch(
      /if:\s*(?:\$\{\{\s*)?github\.event_name\s*!=\s*'workflow_dispatch'\s*\|\|\s*github\.ref\s*==\s*'refs\/heads\/main'/,
    );
  });

  it("ci.yml builds the sibling REA with the compiler that checkout installed", () => {
    // `npx tsc` resolves a compiler from a third-party checkout's node_modules or
    // from the registry, inside a privileged job. The checkout already installed
    // typescript, so run that binary and fail loudly when it is missing.
    const ci = read("ci.yml");
    expect(ci).not.toMatch(/npx\s+tsc/);
    expect(ci).toMatch(/node_modules\/\.bin\/tsc/);
  });
});
