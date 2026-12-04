import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runCli } from "../src/cli.js";
import { handleMcpRequest, type McpEngineHandlers } from "../src/mcp/server.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-protect-skip-"));
  tempDirs.push(dir);
  return dir;
}

/** An XML plist whose root is not a <dict>: the shield records a skip for it. */
function writeSkippedPlistFixture(dir: string): string {
  const path = join(dir, "array-root.plist");
  writeFileSync(path, '<plist version="1.0"><array><string>x</string></array></plist>', "utf8");
  return path;
}

afterEach(() => {
  vi.restoreAllMocks();
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("a recorded protection skip is not reported as success", () => {
  it("exits 2 from the CLI when the engine recorded protectionSkipped", async () => {
    const dir = makeTempDir();
    const input = writeSkippedPlistFixture(dir);
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});

    const code = await runCli(["protect", input, "--output", join(dir, "out.plist"), "--json"]);
    const printed = logSpy.mock.calls.map((args) => String(args[0])).join("\n");

    expect(printed).toContain("protectionSkipped");
    expect(code).toBe(2);
  });

  it("still reports success when the engine did not record a skip", async () => {
    const dir = makeTempDir();
    const input = writeSkippedPlistFixture(dir);
    const handlers: McpEngineHandlers = makeHandlers(() => ({
      outputPath: join(dir, "clean.out.plist"),
    }));

    const res = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "bla_protect", arguments: { input_path: input } },
      },
      handlers,
    );
    const result = res!.result as { isError: boolean };
    expect(result.isError).toBe(false);
  });

  it("returns isError from bla_protect when the engine recorded a skip", async () => {
    const dir = makeTempDir();
    const input = writeSkippedPlistFixture(dir);
    const handlers: McpEngineHandlers = makeHandlers(() => ({
      outputPath: join(dir, "skipped.out.plist"),
      protectionSkipped: "XML plist root element is not a <dict>",
    }));

    const res = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "bla_protect", arguments: { input_path: input } },
      },
      handlers,
    );

    expect(res?.error).toBeUndefined();
    const result = res!.result as {
      isError: boolean;
      structuredContent?: Record<string, unknown>;
    };
    expect(result.isError).toBe(true);
    expect(result.structuredContent?.protectionSkipped).toBe(
      "XML plist root element is not a <dict>",
    );
  });
});

function makeHandlers(protectTarget: () => unknown): McpEngineHandlers {
  return {
    hardenProject: vi.fn(),
    defendTarget: vi.fn(),
    auditTarget: vi.fn(),
    protectTarget: vi.fn(protectTarget),
    verifyTarget: vi.fn(),
    runShowcaseBenchmark: vi.fn(),
    emitCompileTimeNativeHeader: vi.fn(),
    runDoctor: vi.fn(),
    inspectReleaseExposure: vi.fn(),
    initBlaConfig: vi.fn(),
  };
}
