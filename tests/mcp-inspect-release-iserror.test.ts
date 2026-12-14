import { describe, expect, it } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  handleMcpRequest,
  type McpEngineHandlers,
} from "../src/mcp/server.js";
import { hardenProject } from "../src/engine/harden.js";
import { defendTarget } from "../src/engine/defender.js";
import { auditTarget } from "../src/engine/auditor.js";
import { protectTarget } from "../src/engine/protector.js";
import { verifyTarget } from "../src/engine/verifier.js";
import { runShowcaseBenchmark } from "../src/engine/benchmark.js";
import { emitCompileTimeNativeHeader } from "../src/shields/formats/headers.js";
import { runDoctor } from "../src/setup/doctor.js";
import { inspectReleaseExposure } from "../src/core/release-exposure.js";
import { initBlaConfig } from "../src/core/config.js";

/**
 * MCP `isError` must mirror the CLI exit contract for `bla_inspect_release`:
 * the CLI exits 2 unless the exposure scan is `complete`
 * (cli.ts inspect-release dispatch), but the MCP tool never set `refused`,
 * so a partial (truncated) scan reported `isError: false` and an agent
 * keying on `isError` treated an incomplete scan as clean.
 */

function handlersWith(overrides: Partial<McpEngineHandlers>): McpEngineHandlers {
  return {
    hardenProject,
    defendTarget,
    auditTarget,
    protectTarget,
    verifyTarget,
    runShowcaseBenchmark,
    emitCompileTimeNativeHeader,
    runDoctor,
    inspectReleaseExposure,
    initBlaConfig,
    ...overrides,
  };
}

function exposureReport(status: "complete" | "partial") {
  return {
    evidenceBasis: "static-file-observation" as const,
    status,
    scope: "local-map-and-js-ts-css-files-only" as const,
    filesInspected: 3,
    bytesRead: 1024,
    findings: [],
    limitations: status === "partial" ? [{ file: "dist/app.js", reason: "read-size-limit" }] : [],
    networkAccessed: false as const,
    targetModified: false as const,
  };
}

describe("MCP bla_inspect_release isError mirrors CLI exit contract", () => {
  it("partial scan sets isError true; complete scan stays false", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-mcp-inspect-"));
    try {
      const partial = handlersWith({
        inspectReleaseExposure: (() => exposureReport("partial")) as typeof inspectReleaseExposure,
      });
      const res = await handleMcpRequest(
        {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "bla_inspect_release", arguments: { path: dir } },
        },
        partial,
      );
      expect(res?.error).toBeUndefined();
      expect((res!.result as { isError?: boolean }).isError).toBe(true);

      const complete = handlersWith({
        inspectReleaseExposure: (() => exposureReport("complete")) as typeof inspectReleaseExposure,
      });
      const okRes = await handleMcpRequest(
        {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "bla_inspect_release", arguments: { path: dir } },
        },
        complete,
      );
      expect((okRes!.result as { isError?: boolean }).isError).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
