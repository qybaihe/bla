import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { handleMcpRequest } from "../src/mcp/server.js";

// A C1 control char (U+009B, the 8-bit CSI introducer) carried by an
// artifact-derived path. JSON.stringify leaves it intact; the CLI escapes it
// via stringifySanitizedJson, and the MCP text content must do the same so the
// host terminal never receives the raw byte.
const C1 = "\u009b";
const C1_ESCAPED = "\\u009b";

const tempDirs: string[] = [];
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

type ToolResult = { content: { type: string; text: string }[]; structuredContent: Record<string, unknown> };

async function callTool(name: string, args: Record<string, unknown>): Promise<ToolResult> {
  const res = await handleMcpRequest({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name, arguments: args },
  });
  return res?.result as ToolResult;
}

describe("MCP tool results are sanitized like the CLI", () => {
  it("escapes C1 control characters in the success-path tool result text", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-mcp-c1-"));
    tempDirs.push(dir);
    // A real, verifiable file whose path carries the control char.
    const file = join(dir, `payload${C1}name.js`);
    writeFileSync(file, "module.exports = 1;\n", "utf8");

    const result = await callTool("bla_verify_weave", { path: file, verbose: true });
    expect(result.content[0]!.text).not.toContain(C1);
    expect(result.content[0]!.text).toContain(C1_ESCAPED);
  });

  it("escapes C1 control characters in the last-resort error text", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-mcp-c1-err-"));
    tempDirs.push(dir);
    // A path that makes the engine throw; the error message carries the byte.
    const missing = join(dir, `missing${C1}entry.js`);

    const result = await callTool("bla_verify_weave", { path: missing });
    const text = result.content[0]!.text;
    expect(text).not.toContain(C1);
  });
});
