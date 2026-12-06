import { describe, expect, it } from "vitest";
import { getClientConfigAdapter } from "../src/setup/clients.js";
for (const format of ["json-mcpServers", "json-vscode", "json-opencode"] as const) {
  describe(format, () => {
    it.each(["\n", "\r\n", "\r"])("reads and updates BOM-prefixed JSONC with %j line endings", (newline) => {
      const adapter = getClientConfigAdapter(format);
      const raw = "\uFEFF// client settings" + newline + '{"setting":"preserve",}' + newline;
      expect(adapter.readServer(raw).status).toBe("not_configured");
      const result = adapter.upsertServer(raw, "bla", { command:"npx", args:["bla-agents", "mcp"] });
      expect(JSON.parse(result).setting).toBe("preserve");
      expect(adapter.readServer(result).status).toBe("valid");
    });
    it("preserves a BOM inside a quoted argument", () => {
      const adapter = getClientConfigAdapter(format);
      const raw = adapter.upsertServer(null, "bla", {command:"node", args:["\uFEFFvalue"]});
      expect(adapter.readServer(raw).entry?.args).toEqual(["\uFEFFvalue"]);
    });
  });
}
