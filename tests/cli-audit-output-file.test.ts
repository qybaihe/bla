import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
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
    expect(report.schemaVersion).toBe("bla-agents-report/v1");
  });

  it("writes SARIF to the file without the JSON report envelope version", async () => {
    const dir = makeDir();
    const input = join(dir, "input.js");
    const output = join(dir, "reports", "audit.sarif");
    writeFileSync(input, "export const answer = 42;\n", "utf8");
    capture();

    const code = await runCli(["audit", input, "--sarif", "--output", output]);

    expect(code).toBe(0);
    expect(stdout).toEqual([]);
    const sarif = JSON.parse(readFileSync(output, "utf8")) as Record<string, unknown>;
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.schemaVersion).toBeUndefined();
  });

  it("writes the inspect-release JSON report to the file instead of stdout", async () => {
    const dir = makeDir();
    const input = join(dir, "input.js");
    const output = join(dir, "reports", "inspect.json");
    writeFileSync(input, "export const answer = 42;\n", "utf8");
    capture();

    const code = await runCli(["inspect-release", input, "--output", output]);

    expect(code).toBe(0);
    expect(stdout).toEqual([]);
    const report = JSON.parse(readFileSync(output, "utf8")) as Record<string, unknown>;
    expect(report.status).toBe("complete");
    expect(report.schemaVersion).toBe("bla-agents-report/v1");
  });

  it("preserves exit code 2 on inspect-release -o when the scan is incomplete", async () => {
    const dir = makeDir();
    const input = join(dir, "bundle.map");
    const output = join(dir, "reports", "inspect.json");
    writeFileSync(input, "{", "utf8");
    capture();

    const code = await runCli(["inspect-release", input, "--output", output]);

    expect(code).toBe(2);
    expect(stdout).toEqual([]);
    const report = JSON.parse(readFileSync(output, "utf8")) as Record<string, unknown>;
    expect(report.status).toBe("partial");
    expect(report.schemaVersion).toBe("bla-agents-report/v1");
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

  it("refuses to overwrite the scanned input artifact on audit and inspect-release", async () => {
    const dir = makeDir();
    const input = join(dir, "input.js");
    const source = "export const answer = 42;\n";
    writeFileSync(input, source, "utf8");
    capture();

    expect(await runCli(["audit", input, "--json", "--output", input])).toBe(1);
    expect(readFileSync(input, "utf8")).toBe(source);

    expect(await runCli(["inspect-release", input, "--output", input])).toBe(1);
    expect(readFileSync(input, "utf8")).toBe(source);
  });

  it("writes lint JSON, SARIF, and text reports to --output files", async () => {
    const dir = makeDir();
    mkdirSync(join(dir, "dist"), { recursive: true });
    writeFileSync(join(dir, "dist", "main.js"), "export const answer = 42;\n", "utf8");
    const jsonOut = join(dir, "reports", "lint.json");
    const sarifOut = join(dir, "reports", "lint.sarif");
    const textOut = join(dir, "reports", "lint.txt");
    capture();

    expect(await runCli(["lint", join(dir, "dist"), "--json", "--output", jsonOut])).toBe(0);
    expect(await runCli(["lint", join(dir, "dist"), "--sarif", "--output", sarifOut])).toBe(0);
    expect(await runCli(["lint", join(dir, "dist"), "--output", textOut])).toBe(0);

    expect(stdout).toEqual([]);
    const report = JSON.parse(readFileSync(jsonOut, "utf8")) as Record<string, unknown>;
    expect(report.schema).toBe("bla-packaging-gates/v1");
    expect(report.schemaVersion).toBe("bla-agents-report/v1");
    const sarif = JSON.parse(readFileSync(sarifOut, "utf8")) as Record<string, unknown>;
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.schemaVersion).toBeUndefined();
    expect(readFileSync(textOut, "utf8")).toContain("BLA packaging gates");
  });

  it("refuses writing a lint report inside .git", async () => {
    const dir = makeDir();
    mkdirSync(join(dir, "dist"), { recursive: true });
    writeFileSync(join(dir, "dist", "main.js"), "export const answer = 42;\n", "utf8");
    const output = join(dir, ".git", "lint.json");
    capture();

    expect(await runCli(["lint", join(dir, "dist"), "--json", "--output", output])).toBe(1);
    expect(existsSync(output)).toBe(false);
  });

  it("refuses a report path that resolves through a symlink to the scanned input file", async () => {
    const dir = makeDir();
    const input = join(dir, "input.js");
    const alias = join(dir, "alias.js");
    const source = "export const answer = 42;\n";
    writeFileSync(input, source, "utf8");
    let linked = true;
    try {
      symlinkSync(input, alias);
    } catch {
      linked = false;
    }
    if (!linked) return;
    capture();

    expect(await runCli(["audit", input, "--json", "--output", alias])).toBe(1);
    expect(readFileSync(input, "utf8")).toBe(source);
  });
});
