import { performance } from "node:perf_hooks";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  handleMcpRequest,
  MAX_STRING_ARG_CHARS,
  type McpEngineHandlers,
} from "../src/mcp/server.js";

function spyHandlers(): McpEngineHandlers {
  return {
    hardenProject: vi.fn(),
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
}

async function call(name: string, args: Record<string, unknown>) {
  const handlers = spyHandlers();
  const res = await handleMcpRequest(
    {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name, arguments: args },
    },
    handlers,
  );
  return { res, handlers };
}

describe("MCP string-length and numeric magnitude bounds", () => {
  it("rejects a string argument beyond the default length cap", async () => {
    const { res, handlers } = await call("bla_harden", {
      seed: "s".repeat(65_537),
    });
    expect(res?.error?.code).toBe(-32602);
    expect(res?.error?.message).toContain("character limit");
    for (const fn of Object.values(handlers)) expect(fn).not.toHaveBeenCalled();
  });

  it("accepts string arguments within the cap", async () => {
    const { res } = await call("bla_harden", { seed: "deterministic-seed" });
    expect(res?.error).toBeUndefined();
  });

  it("rejects an astronomically large numeric argument", async () => {
    const { res, handlers } = await call("bla_discover", { offset: 2_000_000_000 });
    expect(res?.error?.code).toBe(-32602);
    expect(res?.error?.message).toContain("magnitude");
    for (const fn of Object.values(handlers)) expect(fn).not.toHaveBeenCalled();
  });

  it("accepts realistic numeric arguments", async () => {
    const { res } = await call("bla_discover", { offset: 0 });
    expect(res?.error).toBeUndefined();
  });

  it.each(["constructor", "toString", "valueOf", "hasOwnProperty"])(
    "rejects Object.prototype key '%s' when additionalProperties is false",
    async (key) => {
      const { res, handlers } = await call("bla_harden", {
        dry_run: true,
        [key]: "x",
      });
      expect(res?.error?.code).toBe(-32602);
      expect(res?.error?.message).toContain(`unknown argument '${key}'`);
      for (const fn of Object.values(handlers)) expect(fn).not.toHaveBeenCalled();
    },
  );

  it("suggests the closest known tool and argument names", async () => {
    const tool = await call("bla_hardne", {});
    expect(tool.res?.error?.code).toBe(-32602);
    expect(tool.res?.error?.message).toContain("did you mean 'bla_harden'");

    const dryRun = await call("bla_harden", { dryRun: true });
    expect(dryRun.res?.error?.code).toBe(-32602);
    expect(dryRun.res?.error?.message).toMatch(
      /unknown argument 'dryRun'.*did you mean 'dry_run'/,
    );

    const selfSeal = await call("bla_harden", { selfSeal: true });
    expect(selfSeal.res?.error?.code).toBe(-32602);
    expect(selfSeal.res?.error?.message).toMatch(
      /unknown argument 'selfSeal'.*did you mean 'self_seal'/,
    );
  });

  it("skips did-you-mean edit distance for oversized unknown tool and argument names", async () => {
    const oversizedTool = `bla_harden${"x".repeat(1024 * 1024)}`;
    const toolStart = performance.now();
    const tool = await call(oversizedTool, {});
    const toolElapsed = performance.now() - toolStart;
    expect(tool.res?.error?.code).toBe(-32602);
    expect(tool.res?.error?.message).toContain("unknown BLA MCP tool");
    expect(tool.res?.error?.message).not.toContain("did you mean");
    expect(toolElapsed).toBeLessThan(50);
    for (const fn of Object.values(tool.handlers)) expect(fn).not.toHaveBeenCalled();

    const oversizedKey = `dry_run${"x".repeat(1024 * 1024)}`;
    const argStart = performance.now();
    const arg = await call("bla_harden", { [oversizedKey]: true });
    const argElapsed = performance.now() - argStart;
    expect(arg.res?.error?.code).toBe(-32602);
    expect(arg.res?.error?.message).toContain("unknown argument");
    expect(arg.res?.error?.message).not.toContain("did you mean");
    expect(argElapsed).toBeLessThan(50);
    for (const fn of Object.values(arg.handlers)) expect(fn).not.toHaveBeenCalled();
  });

  it("rejects a string array item beyond the default character cap", async () => {
    const { res, handlers } = await call("bla_harden", {
      dry_run: true,
      exclude: ["dist/vendor", "x".repeat(70_000)],
    });
    expect(res?.error?.code).toBe(-32602);
    expect(res?.error?.message).toContain("character limit");
    for (const fn of Object.values(handlers)) expect(fn).not.toHaveBeenCalled();
  });

  it("rejects a string array item one character over the cap", async () => {
    const { res, handlers } = await call("bla_harden", {
      dry_run: true,
      exclude: ["x".repeat(MAX_STRING_ARG_CHARS + 1)],
    });
    expect(res?.error?.code).toBe(-32602);
    expect(res?.error?.message).toContain(`${MAX_STRING_ARG_CHARS}-character limit`);
    for (const fn of Object.values(handlers)) expect(fn).not.toHaveBeenCalled();
  });
});
