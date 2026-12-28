import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { handleMcpRequest, type McpEngineHandlers } from "../src/mcp/server.js";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

async function call(name: string, args: Record<string, unknown>) {
  const res = await handleMcpRequest({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name, arguments: args },
  });
  expect(res?.error).toBeUndefined();
  const result = res!.result as {
    isError: boolean;
    content: ReadonlyArray<{ type: string; text: string }>;
  };
  return result;
}

describe("MCP error text path redaction", () => {
  it("does not leak the operator's absolute paths in engine error text", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-redact-probe-"));
    dirs.push(dir);
    const missing = join(dir, "does-not-exist.js");
    const result = await call("bla_protect", { input_path: missing });
    expect(result.isError).toBe(true);
    const text = result.content.map((c) => c.text).join("\n");
    expect(text).not.toContain(missing);
    expect(text).not.toContain(dir);
    expect(text).toContain("<path>");
  });

  it("redacts realpath-resolved temp paths such as /private/var/... on macOS", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-redact-realpath-"));
    dirs.push(dir);
    const realDir = realpathSync(dir);
    const missing = join(realDir, "does-not-exist.js");
    const result = await call("bla_protect", { input_path: missing });
    expect(result.isError).toBe(true);
    const text = result.content.map((c) => c.text).join("\n");
    expect(text).not.toContain(realDir);
    expect(text).toBe(
      `Unsupported or missing target path: ${join("<path>", basename(dir), "does-not-exist.js")}`,
    );
  });

  it("does not mangle sibling directories that share a prefix with cwd", async () => {
    const sibling = `${process.cwd()}-secret/customer.js`;
    const inside = join(process.cwd(), "customer.js");
    const text = await callProtectError(`Cannot read ${sibling} while loading ${inside}`);
    expect(text).not.toContain("<path>-secret");
    expect(text).not.toContain(process.cwd());
    expect(text).toContain("customer.js");
  });

  it("redacts POSIX paths outside known roots without mangling URLs or prose", async () => {
    const text = await callProtectError(
      "Missing /etc/bla-missing/secret.js, /private/tmp/bla-missing/out.js and /opt/bla/tool.js; see https://example.com/etc/docs and/or etc/opt",
    );
    expect(text).not.toContain("/etc/bla-missing/secret.js");
    expect(text).not.toContain("/private/tmp/bla-missing/out.js");
    expect(text).not.toContain("/opt/bla/tool.js");
    expect(text).toContain("<path>");
    expect(text).toContain("https://example.com/etc/docs");
    expect(text).toContain("and/or etc/opt");
  });

  it("keeps the documented structuredContent on a thrown engine error", async () => {
    const result = await callProtectErrorResult("engine exploded");
    expect(result.isError).toBe(true);
    expect(result.structuredContent).toEqual({ error: "engine exploded" });
  });

  it("redacts UNC paths outside the known roots", async () => {
    const text = await callProtectError(
      "UNKNOWN: unknown error, lstat '\\\\fileserver\\share\\secret\\foo.json'",
    );
    expect(text).not.toContain("fileserver");
    expect(text).not.toContain("secret");
    expect(text).toContain("<path>");
  });

  it("escapes C1 control bytes in structuredContent.error the same way as content text", async () => {
    const result = await callProtectErrorResult("bad path \u0085 hidden");
    const text = result.content.map((c) => c.text).join("\n");
    const structured = (result.structuredContent as { error: string }).error;
    expect(text).not.toContain("\u0085");
    expect(structured).not.toContain("\u0085");
  });
});

async function callProtectError(message: string): Promise<string> {
  const result = await callProtectErrorResult(message);
  return result.content.map((c) => c.text).join("\n");
}

async function callProtectErrorResult(message: string): Promise<{
  isError: boolean;
  content: ReadonlyArray<{ type: string; text: string }>;
  structuredContent?: unknown;
}> {
  const handlers: McpEngineHandlers = {
    hardenProject: vi.fn(),
    defendTarget: vi.fn(),
    auditTarget: vi.fn(),
    protectTarget: vi.fn(() => {
      throw new Error(message);
    }),
    verifyTarget: vi.fn(),
    runShowcaseBenchmark: vi.fn(),
    emitCompileTimeNativeHeader: vi.fn(),
    runDoctor: vi.fn(),
    inspectReleaseExposure: vi.fn(),
    initBlaConfig: vi.fn(),
  };
  const res = await handleMcpRequest(
    {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "bla_protect", arguments: { input_path: "placeholder.js" } },
    },
    handlers,
  );
  expect(res?.error).toBeUndefined();
  const result = res!.result as {
    isError: boolean;
    content: ReadonlyArray<{ type: string; text: string }>;
    structuredContent?: unknown;
  };
  expect(result.isError).toBe(true);
  return result;
}
