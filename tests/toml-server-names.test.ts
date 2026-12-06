import { expect, it } from "vitest";
import { readCodexTomlMcp, writeCodexTomlMcp, removeCodexTomlMcp } from "../src/setup/clients.js";

it.each(["my.server", "local helper", 'quoted"name'])("keeps server name %j as one TOML key segment", serverName => {
  const other = '[mcp_servers.my]\ncommand = "other"\nargs = []\n';
  const registration = { command: "npx", args: ["bla-agents", "mcp"] };
  const content = writeCodexTomlMcp(other, serverName, registration);
  expect(content).toContain(`[mcp_servers.${JSON.stringify(serverName)}]`);
  expect(readCodexTomlMcp(content, serverName).entry).toEqual(registration);
  const updated = writeCodexTomlMcp(content, serverName, {command:"node", args:["server.js"]});
  expect(readCodexTomlMcp(updated, serverName).entry?.command).toBe("node");
  expect(readCodexTomlMcp(updated, "my").entry?.command).toBe("other");
  const removed = removeCodexTomlMcp(updated, serverName);
  expect(removed.removed).toBe(true);
  expect(readCodexTomlMcp(removed.content, serverName).status).toBe("not_configured");
  expect(readCodexTomlMcp(removed.content, "my").entry?.command).toBe("other");
  expect(readCodexTomlMcp(writeCodexTomlMcp(null, serverName, registration), serverName).entry).toEqual(registration);
});
