import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runCli } from "../src/cli.js";

/**
 * `-o/--output` is documented for the writing commands, but `audit` and
 * `inspect-release` accepted it and silently dropped it: the report always went
 * to stdout. Agents that redirect reports to a file got an empty file and no
 * error. These commands must honour the flag and admit the path like every
 * other writer.
 */
const tempDirs: string[] = [];
const originalLog = console.log;
let stdout: string[] = [];

function makeDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-cli-report-output-"));
  tempDirs.push(dir);
  return dir;
}

function capture(): void {
  stdout = [];
  console.log = (...args: unknown[]) => stdout.push(args.map(String).join(" "));
}

afterEach(() => {
  console.log = originalLog;
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("report commands honour --output", () => {
  it("writes the audit JSON report to the file instead of stdout", async () => {
    const dir = makeDir();
    const input = join(dir, "input.js");
    const output = join(dir, "reports", "audit.json");
    writeFileSync(input, "export const answer = 42;\n", "utf8");
    capture();

    const code = await runCli(["audit", input, "--json", "--output", output]);

    expect(code).toBe(0);
    expect(stdout).toEqual([]);
    const report = JSON.parse(readFileSync(output, "utf8")) as Record<string, unknown>;
    expect(report).toHaveProperty("exposureScore");
  });

  it("writes the human audit report to the file too", async () => {
    const dir = makeDir();
    const input = join(dir, "input.js");
    const output = join(dir, "reports", "audit.txt");
    writeFileSync(input, "export const answer = 42;\n", "utf8");
    capture();

    const code = await runCli(["audit", input, "--output", output]);

    expect(code).toBe(0);
    expect(stdout).toEqual([]);
    expect(readFileSync(output, "utf8").length).toBeGreaterThan(0);
  });

  it("refuses a report path inside .git before writing anything", async () => {
    const dir = makeDir();
    const input = join(dir, "input.js");
    const output = join(dir, ".git", "audit.json");
    writeFileSync(input, "export const answer = 42;\n", "utf8");
    capture();

    const code = await runCli(["audit", input, "--json", "--output", output]);

    expect(code).toBe(1);
    expect(existsSync(output)).toBe(false);
  });
});
