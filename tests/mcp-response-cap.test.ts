import { describe, expect, it, vi } from "vitest";
import { handleMcpRequest, type McpEngineHandlers } from "../src/mcp/server.js";

// SF-06 (response part): tool responses are capped. A huge engine payload is
// replaced by an honest truncated summary instead of flooding the client.
const handlers = (): McpEngineHandlers => ({
  hardenProject: vi.fn(),
  defendTarget: vi.fn(),
  auditTarget: vi.fn(),
  protectTarget: vi.fn(),
  verifyTarget: vi.fn(),
  runShowcaseBenchmark: vi.fn(),
  emitCompileTimeNativeHeader: vi.fn(() => ({
    language: "c",
    intensity: "balanced",
    filename: "defense.h",
    content: "x".repeat(3_000_000),
    note: "huge",
  })),
  runDoctor: vi.fn(),
  inspectReleaseExposure: vi.fn(),
  initBlaConfig: vi.fn(),
});

describe("MCP response cap", () => {
  it("caps an oversized tool response with a truncated summary", async () => {
    const res = await handleMcpRequest(
      { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "bla_emit_headers", arguments: { language: "c" } } },
      handlers(),
    );
    const result = res!.result as {
      content: ReadonlyArray<{ text: string }>;
      structuredContent: Record<string, unknown>;
    };
    const text = result.content.map((c) => c.text).join("\n");
    expect(text.length).toBeLessThan(2_000_000);
    expect(text).toMatch(/truncated|response.*cap|exceeds/i);
    expect(String(result.structuredContent.truncated)).toBe("true");
  });

  it("passes ordinary responses through untouched", async () => {
    const h = handlers();
    (h.emitCompileTimeNativeHeader as ReturnType<typeof vi.fn>).mockReturnValue({
      language: "c",
      intensity: "balanced",
      filename: "defense.h",
      content: "/* small */\n",
    });
    const res = await handleMcpRequest(
      { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "bla_emit_headers", arguments: { language: "c" } } },
      h,
    );
    const result = res!.result as { structuredContent: Record<string, unknown> };
    expect(result.structuredContent.filename).toBe("defense.h");
    expect(result.structuredContent.truncated).toBeUndefined();
  });
});
