import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runCli } from "../src/cli.js";

/**
 * Agents and CI gates parse `--json` output. Without a versioned envelope they
 * cannot tell which report shape they are reading, so a field rename ships as a
 * silent break. The CLI already prints sanitized JSON; it should name the shape.
 */
const SCHEMA_VERSION = "bla-agents-report/v1";

const tempDirs: string[] = [];
const originalLog = console.log;
let stdout: string[] = [];

function makeDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-cli-json-schema-"));
  tempDirs.push(dir);
  return dir;
}

function captureJson(): void {
  stdout = [];
  console.log = (...args: unknown[]) => stdout.push(args.map(String).join(" "));
}

function parseStdout(): Record<string, unknown> {
  return JSON.parse(stdout.join("\n")) as Record<string, unknown>;
}

afterEach(() => {
  console.log = originalLog;
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("CLI JSON reports carry a schema version", () => {
  it("versions the audit report", async () => {
    const dir = makeDir();
    const input = join(dir, "input.js");
    writeFileSync(input, "export const answer = 42;\n", "utf8");
    captureJson();

    const code = await runCli(["audit", input, "--json"]);

    expect(code).toBe(0);
    expect(parseStdout().schemaVersion).toBe(SCHEMA_VERSION);
  });

  it("versions the verification report", async () => {
    const dir = makeDir();
    const input = join(dir, "input.js");
    writeFileSync(input, "export const answer = 42;\n", "utf8");
    captureJson();

    await runCli(["verify", input, "--json"]);

    expect(parseStdout().schemaVersion).toBe(SCHEMA_VERSION);
  });

  it("versions the protection report and leaves the artifact valid", async () => {
    const dir = makeDir();
    const input = join(dir, "input.js");
    const output = join(dir, "output.js");
    writeFileSync(input, "export const answer = 42;\n", "utf8");
    captureJson();

    const code = await runCli(["protect", input, "--output", output, "--json"]);

    expect(code).toBe(0);
    expect(parseStdout().schemaVersion).toBe(SCHEMA_VERSION);
    expect(readFileSync(output, "utf8").length).toBeGreaterThan(0);
  });
});
