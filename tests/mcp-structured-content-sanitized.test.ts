import { describe, expect, it, vi } from "vitest";
import { handleMcpRequest, type McpEngineHandlers } from "../src/mcp/server.js";

// SF-06: structuredContent must be sanitized exactly like the text channel.
// Artifact-derived names carrying C1 controls or absolute host paths must not
// reach the MCP client raw, on the success path or the error path.
const handlers = (): McpEngineHandlers => ({
  hardenProject: vi.fn(),
  defendTarget: vi.fn(),
  auditTarget: vi.fn(),
  protectTarget: vi.fn(() => {
    throw new Error("boom at C:\\Users\\operator\\secret\\app.js");
  }),
  verifyTarget: vi.fn(),
  runShowcaseBenchmark: vi.fn(),
  emitCompileTimeNativeHeader: vi.fn(() => ({
    language: "c",
    intensity: "balanced",
    filename: "evil\u009b[8m\u009d.js",
    content: "/* header */\n",
    note: "path C:\\Users\\operator\\proj\\out.h",
  })),
  runDoctor: vi.fn(),
  inspectReleaseExposure: vi.fn(),
  initBlaConfig: vi.fn(),
});

describe("MCP structuredContent sanitization", () => {
  it("sanitizes the success payload (controls escaped, host paths redacted)", async () => {
    const res = await handleMcpRequest(
      { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "bla_emit_headers", arguments: { language: "c" } } },
      handlers(),
    );
    const result = res!.result as {
      content: ReadonlyArray<{ text: string }>;
      structuredContent: Record<string, unknown>;
    };
    const raw = JSON.stringify(result.structuredContent);
    expect(raw).not.toContain("\u009b");
    expect(raw).not.toContain("C:\\Users\\operator");
    expect(String(result.structuredContent.filename)).toContain("?");
  });

  it("sanitizes the error structuredContent too", async () => {
    const res = await handleMcpRequest(
      { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "bla_protect", arguments: { input_path: "x.js" } } },
      handlers(),
    );
    const result = res!.result as { structuredContent: { error: string } };
    expect(result.structuredContent.error).not.toContain("C:\\Users\\operator");
    expect(result.structuredContent.error).toContain("<path>");
  });
});
