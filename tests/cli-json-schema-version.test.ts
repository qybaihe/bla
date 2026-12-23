import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runCli } from "../src/cli.js";
import { handleMcpRequest } from "../src/mcp/server.js";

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

  it("versions the harden dry-run report", async () => {
    const dir = makeDir();
    mkdirSync(join(dir, "dist"), { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "schema-harden", version: "1.0.0" }), "utf8");
    writeFileSync(join(dir, "dist", "main.js"), "export const answer = 42;\n", "utf8");
    captureJson();

    const code = await runCli(["harden", dir, "--dry-run", "--json"]);

    expect(code).toBe(0);
    expect(parseStdout().schemaVersion).toBe(SCHEMA_VERSION);
  });

  it("versions the one-click defend report", async () => {
    const dir = makeDir();
    const input = join(dir, "input.js");
    const output = join(dir, "defended.js");
    writeFileSync(input, "export const answer = 42;\n", "utf8");
    captureJson();

    const code = await runCli(["defend", input, "--seed", "s", "--intensity", "stealth", "-o", output, "--json"]);

    expect(code).toBe(0);
    expect(parseStdout().schemaVersion).toBe(SCHEMA_VERSION);
    expect(readFileSync(output, "utf8").length).toBeGreaterThan(0);
  });

  it("versions the showcase benchmark report", async () => {
    captureJson();

    const code = await runCli(["benchmark", "--json"]);

    expect(code).toBe(0);
    expect(parseStdout().schemaVersion).toBe(SCHEMA_VERSION);
  }, 60000);

  it("versions the release exposure report", async () => {
    const dir = makeDir();
    const input = join(dir, "bundle.js");
    writeFileSync(input, "export const answer = 42;\n", "utf8");
    captureJson();

    const code = await runCli(["inspect-release", input, "--json"]);

    expect(code).toBe(0);
    expect(parseStdout().schemaVersion).toBe(SCHEMA_VERSION);
  });

  it("versions administrative and restore JSON outputs", async () => {
    const dir = makeDir();
    captureJson();
    expect(await runCli(["init", dir, "--json"])).toBe(0);
    expect(parseStdout().schemaVersion).toBe(SCHEMA_VERSION);

    captureJson();
    expect(await runCli(["update", "--json"])).toBe(0);
    expect(parseStdout().schemaVersion).toBe(SCHEMA_VERSION);

    captureJson();
    await runCli(["harden", dir, "--restore", "--dry-run", "--json"]);
    expect(parseStdout().schemaVersion).toBe(SCHEMA_VERSION);

    captureJson();
    await runCli(["doctor", "--json"]);
    expect(parseStdout().schemaVersion).toBe(SCHEMA_VERSION);
  });

  it("versions MCP structured payloads", async () => {
    const dir = makeDir();
    writeFileSync(join(dir, "main.js"), "export const answer = 42;\n", "utf8");
    const res = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "bla_lint", arguments: { directory: dir } },
    });
    const structured = (res?.result as { structuredContent?: Record<string, unknown> } | undefined)
      ?.structuredContent;
    expect(structured?.schemaVersion).toBe(SCHEMA_VERSION);
  });

  it("leaves SARIF output on its own SARIF 2.1.0 schema", async () => {
    const dir = makeDir();
    const input = join(dir, "input.js");
    writeFileSync(input, "export const answer = 42;\n", "utf8");
    captureJson();

    const code = await runCli(["audit", input, "--sarif"]);

    expect(code).toBe(0);
    const sarif = parseStdout();
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.schemaVersion).toBeUndefined();
  });
});
