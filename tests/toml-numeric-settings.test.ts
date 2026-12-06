import { expect, it } from "vitest";
import { readCodexTomlMcp, writeCodexTomlMcp } from "../src/setup/clients.js";
it.each(["200_000", "0xDEAD_BEEF", "0o755", "0b1101_0010", "1_000.25", "1e1_0", "+inf", "-inf", "nan"])(
  "preserves valid TOML numeric setting %s during MCP registration",
  (literal) => {
    const raw = `custom_limit = ${literal}\n\n[mcp_servers.bla]\ncommand = "npx"\nargs = ["bla-agents", "mcp"]\n`;
    expect(readCodexTomlMcp(raw).status).toBe("valid");
    const updated = writeCodexTomlMcp(raw, "bla", {command:"npx", args:["bla-agents@3.8.0", "mcp"]});
    expect(updated).toContain(`custom_limit = ${literal}`);
    expect(readCodexTomlMcp(updated).status).toBe("valid");
  },
);
it.each(["1__0", "_10", "10_", "0x_G", "0b102"])("continues to reject malformed numeric value %s", (literal) => {
  expect(readCodexTomlMcp(`custom_limit = ${literal}\n`).status).toBe("malformed");
});
