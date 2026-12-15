import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { handleMcpRequest, type McpEngineHandlers } from "../src/mcp/server.js";

// SF-06 (confinement part): tool path arguments must stay inside the project
// root the server was started in. An absolute path outside it is refused by
// name before any engine handler runs.
const handlers = (): McpEngineHandlers => ({
  hardenProject: vi.fn(),
  defendTarget: vi.fn(),
  auditTarget: vi.fn(() => ({ ok: true })),
  protectTarget: vi.fn(),
  verifyTarget: vi.fn(),
  runShowcaseBenchmark: vi.fn(),
  emitCompileTimeNativeHeader: vi.fn(),
  runDoctor: vi.fn(),
  inspectReleaseExposure: vi.fn(),
  initBlaConfig: vi.fn(),
});

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

async function call(name: string, args: Record<string, unknown>, h = handlers()) {
  const res = await handleMcpRequest(
    { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } },
    h,
  );
  return res!.result as { isError: boolean; content: ReadonlyArray<{ text: string }>; structuredContent?: unknown };
}

describe("MCP path confinement", () => {
  it("refuses a discover directory outside the server root", async () => {
    // Genuinely outside the repo root (tmpdir() may itself be redirected
    // inside the repo by the harness, which would defeat the fixture).
    const outside = mkdtempSync(join(process.cwd(), "..", "..", "bla-mcp-outside-"));
    dirs.push(outside);
    const result = await call("bla_discover", { directory: outside });
    expect(result.isError).toBe(true);
    expect(result.content.map((c) => c.text).join("\n")).toMatch(/outside|confine|Refusing/i);
  });

  it("allows a directory inside the server root", async () => {
    const inside = join(process.cwd(), "target", "tmp", `mcp-inside-${Date.now()}`);
    dirs.push(inside);
    const result = await call("bla_discover", { directory: inside });
    // Engine may report empty/missing, but confinement must not refuse it.
    expect(result.content.map((c) => c.text).join("\n")).not.toMatch(/outside the MCP project root/i);
  });
});
