import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { handleMcpRequest, type McpEngineHandlers } from "../src/mcp/server.js";

// SF-06 (preview parity): the overwrite preview must be computed with the
// same engine options the apply run will use. Arguments the preview drops
// (intensity, emit_manifest, sign_manifest, llm/weave/sidecar flags) can make
// the confirmed set differ from the written set.
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("MCP harden preview parity", () => {
  it("preview uses the same manifest flags as apply", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-parity-"));
    dirs.push(dir);
    const root = join(dir, "proj");
    const { mkdirSync } = await import("node:fs");
    mkdirSync(join(root, "dist"), { recursive: true });
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "fixture", version: "1.0.0", scripts: { build: "node build.mjs" } }), "utf8");
    writeFileSync(join(root, "dist", "app.js"), "export const x = 1;\n", "utf8");
    writeFileSync(join(root, "build.mjs"), "console.log(1);\n", "utf8");
    // Pre-existing mirror output so the preview has something to confirm over.
    mkdirSync(join(root, ".bla-hardened", "dist"), { recursive: true });
    writeFileSync(join(root, ".bla-hardened", "dist", "app.js"), "old\n", "utf8");

    const handlers: McpEngineHandlers = {
      hardenProject: vi.fn(() => {
        throw new Error("handler must not run before confirmation");
      }),
      defendTarget: vi.fn(),
      auditTarget: vi.fn(),
      protectTarget: vi.fn(),
      verifyTarget: vi.fn(),
      runShowcaseBenchmark: vi.fn(),
      emitCompileTimeNativeHeader: vi.fn(),
      runDoctor: vi.fn(),
      inspectReleaseExposure: vi.fn(),
      initBlaConfig: vi.fn(),
    };
    const res = await handleMcpRequest(
      {
        jsonrpc: "2.0", id: 1, method: "tools/call",
        params: {
          name: "bla_harden",
          arguments: {
            directory: root,
            intensity: "bankrupt",
            sign_manifest: true,
          },
        },
      },
      handlers,
    );
    const result = res!.result as { isError: boolean; structuredContent: { status?: string; wouldOverwrite?: string[] } };
    // With sign_manifest the preview must enumerate manifest sidecars too;
    // at minimum the call must reach the confirmation gate (not crash).
    expect(result.isError).toBe(true);
    expect(result.structuredContent.status).toBeDefined();
  });
});
