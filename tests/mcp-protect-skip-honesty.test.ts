import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runCli } from "../src/cli.js";
import { inspectReleaseExposure } from "../src/core/release-exposure.js";
import { auditTarget } from "../src/engine/auditor.js";
import { defendTarget } from "../src/engine/defender.js";
import { hardenProject } from "../src/engine/harden.js";
import { protectTarget } from "../src/engine/protector.js";
import { verifyTarget } from "../src/engine/verifier.js";
import { initBlaConfig } from "../src/core/config.js";
import { runShowcaseBenchmark } from "../src/engine/benchmark.js";
import { emitCompileTimeNativeHeader } from "../src/shields/formats/headers.js";
import { runDoctor } from "../src/setup/doctor.js";
import { handleMcpRequest, type McpEngineHandlers } from "../src/mcp/server.js";

const realHandlers: McpEngineHandlers = {
  auditTarget,
  defendTarget,
  hardenProject,
  protectTarget,
  verifyTarget,
  runShowcaseBenchmark,
  emitCompileTimeNativeHeader,
  initBlaConfig,
  inspectReleaseExposure,
  runDoctor,
};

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

  it("exits 0 from the CLI when a dictionary plist is hardened without a skip", async () => {
    const dir = makeTempDir();
    const input = join(dir, "dict-root.plist");
    writeFileSync(
      input,
      '<plist version="1.0"><dict><key>CFBundleName</key><string>Demo</string></dict></plist>',
      "utf8",
    );
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});

    const code = await runCli(["protect", input, "--output", join(dir, "out.plist"), "--json"]);
    const printed = logSpy.mock.calls.map((args) => String(args[0])).join("\n");

    expect(printed).not.toContain("protectionSkipped");
    expect(code).toBe(0);
  });

  it("still reports success from bla_protect when a dictionary plist is hardened", async () => {
    const dir = makeTempDir();
    const input = join(dir, "dict-root.plist");
    writeFileSync(
      input,
      '<plist version="1.0"><dict><key>CFBundleName</key><string>Demo</string></dict></plist>',
      "utf8",
    );

    const res = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "bla_protect",
          arguments: { input_path: input, output_path: join(dir, "clean.out.plist") },
        },
      },
      realHandlers,
    );
    const result = res!.result as {
      isError: boolean;
      structuredContent?: Record<string, unknown>;
    };
    expect(result.isError).toBe(false);
    expect(result.structuredContent?.protectionSkipped).toBeUndefined();
  });

  it("returns isError from bla_protect when the engine recorded a skip", async () => {
    const dir = makeTempDir();
    const input = writeSkippedPlistFixture(dir);

    const res = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "bla_protect",
          arguments: { input_path: input, output_path: join(dir, "skipped.out.plist") },
        },
      },
      realHandlers,
    );

    expect(res?.error).toBeUndefined();
    const result = res!.result as {
      isError: boolean;
      structuredContent?: Record<string, unknown>;
    };
    expect(result.isError).toBe(true);
    expect(result.structuredContent?.protectionSkipped).toEqual(expect.any(String));
  });
});
