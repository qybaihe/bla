import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  getClientConfigAdapter,
  normalizeClientId,
  readClientMcpConfig,
} from "../src/setup/clients.js";
import { parseCliArgs } from "../src/cli.js";

describe("client selectors", () => {
  it.each(["constructor", "__proto__"])("rejects inherited client name %s", (name) => {
    expect(normalizeClientId(name)).toBeNull();
    expect(parseCliArgs(["setup", "--client", name]).argErrors).toHaveLength(1);
  });
  it.each(["constructor", "__proto__", "toString"])("uses the documented fallback for unknown adapter %s", (name) => {
    const adapter = getClientConfigAdapter(name);
    expect(adapter.format).toBe("json-mcpServers");
    expect(adapter.readServer("{}").status).toBe("not_configured");
  });
  it("reads client MCP configs through bounded regular-file checks", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-mcp-config-"));
    try {
      const directoryConfig = join(dir, ".mcp.json");
      mkdirSync(directoryConfig);
      const directoryRes = readClientMcpConfig(directoryConfig, "json-mcpServers", "bla");
      expect(directoryRes.status).toBe("malformed");
      expect(directoryRes.error).toMatch(/not a regular file/i);

      const largeConfig = join(dir, "large.json");
      writeFileSync(largeConfig, Buffer.alloc(8 * 1024 * 1024 + 1, 0x20));
      const largeRes = readClientMcpConfig(largeConfig, "json-mcpServers", "bla");
      expect(largeRes.status).toBe("malformed");
      expect(largeRes.error).toMatch(/limit/i);

      const okConfig = join(dir, "ok.json");
      writeFileSync(
        okConfig,
        JSON.stringify({ mcpServers: { bla: { command: "npx", args: ["bla-agents", "mcp"] } } }),
      );
      expect(readClientMcpConfig(okConfig, "json-mcpServers", "bla").status).toBe("valid");

      const danglingLink = join(dir, "dangling.json");
      const liveLink = join(dir, "linked.json");
      const linkedParent = join(dir, "parent-link");
      try {
        symlinkSync(join(dir, "missing-target.json"), danglingLink);
        symlinkSync(okConfig, liveLink);
        symlinkSync(dir, linkedParent, process.platform === "win32" ? "junction" : "dir");
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "EPERM") throw err;
        return;
      }
      expect(readClientMcpConfig(danglingLink, "json-mcpServers", "bla").status).toBe("malformed");
      expect(readClientMcpConfig(liveLink, "json-mcpServers", "bla").status).toBe("malformed");
      expect(
        readClientMcpConfig(join(linkedParent, "ok.json"), "json-mcpServers", "bla").status,
      ).toBe("valid");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
  it("keeps normalized aliases and explicit formats", () => {
    expect(normalizeClientId("  CLAUDE-CODE ")).toBe("claude_code");
    expect(getClientConfigAdapter("codex").format).toBe("toml-codex");
    expect(getClientConfigAdapter("json-vscode").format).toBe("json-vscode");
  });
});
