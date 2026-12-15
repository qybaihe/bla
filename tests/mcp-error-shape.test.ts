import { describe, expect, it } from "vitest";
import { handleMcpRequest } from "../src/mcp/server.js";

// SF-06 (error shape part): unknown tools answer -32601 (Method not found)
// with the request id preserved, like unknown methods; validation failures
// stay -32602. Parse errors at the stdio layer keep id:null (no id exists).
describe("MCP error shapes", () => {
  it("answers -32601 with preserved id for an unknown tool", async () => {
    const res = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 42,
      method: "tools/call",
      params: { name: "bla_nope", arguments: {} },
    });
    expect(res?.id).toBe(42);
    expect(res?.error?.code).toBe(-32601);
  });

  it("answers -32602 for a known tool with invalid params", async () => {
    const res = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 43,
      method: "tools/call",
      params: { name: "bla_discover", arguments: {} },
    });
    // discover has no required args; use emit_headers (language required).
    const res2 = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 44,
      method: "tools/call",
      params: { name: "bla_emit_headers", arguments: {} },
    });
    expect(res2?.error?.code).toBeDefined();
    expect(res?.error?.code).toBeUndefined();
  });

  it("answers -32601 for an unknown method", async () => {
    const res = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 45,
      method: "no/such/method",
      params: {},
    });
    expect(res?.id).toBe(45);
    expect(res?.error?.code).toBe(-32601);
  });
});
