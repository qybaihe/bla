import { basename } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { handleMcpRequest } from "../src/mcp/server.js";
import { runSmokeCommand } from "../src/engine/harden-apply.js";

const ENV = "BLA_MCP_SMOKE_ALLOW";
const prevEnv = process.env[ENV];
afterEach(() => {
  if (prevEnv === undefined) delete process.env[ENV];
  else process.env[ENV] = prevEnv;
});

function nodeCmd(script: string): string {
  return `"${process.execPath}" -e "${script.replaceAll('"', '\\"')}"`;
}

describe("MCP smoke command operator allowlist", () => {
  it("blocks an executable not listed by BLA_MCP_SMOKE_ALLOW", async () => {
    process.env[ENV] = "definitely-not-node";
    const res = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "bla_harden",
        arguments: {
          directory: process.cwd(),
          apply: true,
          smoke_cmd: nodeCmd("process.exit(0)"),
        },
      },
    });
    expect(res?.error?.code).toBe(-32602);
    expect(res?.error?.message).toMatch(/BLA_MCP_SMOKE_ALLOW/);
    expect(res?.error?.message).toMatch(/not allowed/i);
  });

  it("allows a listed basename and accepts unset policy as before", async () => {
    const { isSmokeCommandAllowedByOperator } = await import("../src/mcp/server.js");
    const command = nodeCmd("process.exit(0)");
    delete process.env[ENV];
    expect(isSmokeCommandAllowedByOperator(command)).toBeUndefined();
    process.env[ENV] = basename(process.execPath);
    expect(isSmokeCommandAllowedByOperator(command)).toBe(true);
    process.env[ENV] = "";
    expect(isSmokeCommandAllowedByOperator(command)).toBe(false);
  });

  it("scrubs secret-looking environment variables from the smoke child", async () => {
    process.env.BLA_SMOKE_TEST_SECRET_TOKEN = "top-secret";
    process.env.BLA_SMOKE_TEST_PLAIN = "kept";
    try {
      const result = await runSmokeCommand({
        command: nodeCmd(
          "process.exit(process.env.BLA_SMOKE_TEST_SECRET_TOKEN ? 3 : process.env.BLA_SMOKE_TEST_PLAIN === 'kept' ? 0 : 4)",
        ),
        cwd: process.cwd(),
        timeoutMs: 15000,
      });
      expect(result.exitCode).toBe(0);
    } finally {
      delete process.env.BLA_SMOKE_TEST_SECRET_TOKEN;
      delete process.env.BLA_SMOKE_TEST_PLAIN;
    }
  });
});
