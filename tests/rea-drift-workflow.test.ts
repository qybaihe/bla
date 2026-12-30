import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

const workflow = readFileSync(
  join(process.cwd(), ".github", "workflows", "rea-drift.yml"),
  "utf8",
);
const pinnedRevision = /REA_PINNED_REVISION:\s*([0-9a-f]+)/.exec(workflow)?.[1];

/**
 * `npm run verify:rea` needs a REA checkout on disk. On a hosted runner the
 * sibling-directory fallback in `ci.yml` can never resolve, so that step always
 * skips and the gate is effectively dead. This workflow is the only place the
 * gate actually runs, which makes it worth pinning down.
 */
describe("REA drift workflow", () => {
  it("pins REA to a full commit SHA", () => {
    const pinned = /REA_PINNED_REVISION:\s*([0-9a-f]+)/.exec(workflow)?.[1];
    expect(pinned).toMatch(/^[0-9a-f]{40}$/);
  });

  it("checks out REA and points the harness at it", () => {
    expect(workflow).toMatch(/repository:\s*morluto\/rea/);
    expect(workflow).toMatch(/ref:\s*\$\{\{\s*env\.REA_PINNED_REVISION\s*\}\}/);
    expect(workflow).toMatch(/REA_ROOT:\s*\$\{\{\s*github\.workspace\s*\}\}\/rea/);
    expect(workflow).toMatch(/npm run verify:rea/);
  });

  it("runs the informational upstream comparison without failing the workflow", () => {
    expect(workflow).toMatch(/ref:\s*main/);
    expect(workflow).toMatch(/continue-on-error:\s*true/);
  });

  it("pins third-party actions by SHA, like the other workflows", () => {
    const used = [...workflow.matchAll(/uses:\s*([^\s]+)/g)].map((m) => m[1]!);
    expect(used.length).toBeGreaterThan(0);
    for (const action of used) expect(action).toMatch(/@[0-9a-f]{40}$/);
  });

  it("declares read-only permissions", () => {
    expect(workflow).toMatch(/permissions:\s*\n\s*contents:\s*read/);
  });

  /**
   * #848 grew `verify:rea` from 74 to 80 assertions against REA tip `dc5ba7664`
   * without moving `REA_PINNED_REVISION` off pre-7.0.0 `66d1bb13`, so the next
   * scheduled run failed on four constants the pin predated. These tests tie the
   * pin to the README repro, the catalogued-tip comments, and the real check
   * count so a catalog refresh cannot leave the pin behind again.
   */
  it("uses the same revision in the README reproduction command", () => {
    const readme = readFileSync(join(process.cwd(), "README.md"), "utf8");
    const readmePin = /git -C \.\.\/rea checkout ([0-9a-f]{40})/.exec(readme)?.[1];
    expect(readmePin).toBe(pinnedRevision);
  });

  it("names the pinned revision in the catalogued-tip comments", () => {
    const short = pinnedRevision!.slice(0, 9);
    const identity = readFileSync(join(process.cwd(), "src", "identity.ts"), "utf8");
    const script = readFileSync(
      join(process.cwd(), "scripts", "verify-rea-constants.mjs"),
      "utf8",
    );
    expect(identity).toContain(short);
    expect(script).toContain(short);
  });

  const tempRoots: string[] = [];
  afterEach(() => {
    for (const root of tempRoots.splice(0)) rmSync(root, { recursive: true, force: true });
  });

  it("states the number of assertions verify:rea actually runs", () => {
    const documented = Number(/passes all (\d+) assertions/.exec(workflow)?.[1]);
    const reaRoot = mkdtempSync(join(tmpdir(), "bla-rea-count-"));
    tempRoots.push(reaRoot);
    mkdirSync(join(reaRoot, "src", "domain"), { recursive: true });
    writeFileSync(join(reaRoot, "src", "domain", "empty.ts"), "export {};\n", "utf8");
    const run = spawnSync(process.execPath, ["scripts/verify-rea-constants.mjs"], {
      cwd: process.cwd(),
      encoding: "utf8",
      env: { ...process.env, REA_ROOT: reaRoot },
    });
    const rows = (run.stdout ?? "")
      .split("\n")
      .filter((line) => /^(?:PASS|FAIL) {2}/.test(line));
    expect(rows.length).toBeGreaterThan(0);
    expect(documented).toBe(rows.length);
  });
});
