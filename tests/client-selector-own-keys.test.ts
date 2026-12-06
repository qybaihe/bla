import { describe, expect, it } from "vitest";
import { getClientConfigAdapter, normalizeClientId } from "../src/setup/clients.js";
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
  it("keeps normalized aliases and explicit formats", () => {
    expect(normalizeClientId("  CLAUDE-CODE ")).toBe("claude_code");
    expect(getClientConfigAdapter("codex").format).toBe("toml-codex");
    expect(getClientConfigAdapter("json-vscode").format).toBe("json-vscode");
  });
});
