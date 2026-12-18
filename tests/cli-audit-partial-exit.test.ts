import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runCli } from "../src/cli.js";

/**
 * `bla audit` is the pre-flight scan a release script gates on. The report
 * already records an incomplete scan (`unreadableFiles`, `walkSkipped`,
 * `reaSimulation.parseStatus !== "complete"`), and `inspect-release` maps that
 * to exit 2 — but `audit` returned 0 unless `--fail-under` tripped. A partial
 * audit therefore passed `bla audit . && publish`.
 */
const tempDirs: string[] = [];
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-audit-partial-exit-"));
  tempDirs.push(dir);
  return dir;
}

describe("bla audit exit code on an incomplete scan", () => {
  it("exits 2 when a nested artifact could not be audited", async () => {
    const dir = scratch();
    writeFileSync(join(dir, "app.js"), "export const answer = 42;\n", "utf8");
    // Recognised by extension but not parseable: the report marks the scan partial.
    writeFileSync(join(dir, "broken.asar"), Buffer.from("not-an-asar"), "utf8");

    expect(await runCli(["audit", dir])).toBe(2);
  });

  it("still exits 0 for a complete scan with no threshold", async () => {
    const dir = scratch();
    writeFileSync(join(dir, "app.js"), "export const answer = 42;\n", "utf8");

    expect(await runCli(["audit", join(dir, "app.js")])).toBe(0);
  });

  it("keeps --fail-under semantics on a complete scan", async () => {
    const dir = scratch();
    const target = join(dir, "app.js");
    writeFileSync(target, "export const value = 42;\n", "utf8");

    expect(await runCli(["audit", target, "--fail-under", "100"])).toBe(0);
    expect(await runCli(["audit", target, "--fail-under", "0"])).toBe(2);
  });
});