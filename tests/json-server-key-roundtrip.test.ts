import { describe, expect, it } from "vitest";
import { getClientConfigAdapter } from "../src/setup/clients.js";
for (const format of ["json-mcpServers", "json-vscode", "json-opencode"] as const) {
  describe(format, () => {
    it.each(["__proto__", "constructor", "toString"])("round-trips server name %s without inherited entries", (name) => {
      const adapter = getClientConfigAdapter(format);
      const original = adapter.upsertServer(null, "unrelated", { command: "other", args: [] });
      expect(adapter.readServer(original, name).status).toBe("not_configured");
      expect(adapter.removeServer(original, name)).toEqual({ content: original, removed: false });
      const written = adapter.upsertServer(original, name, { command: "node", args: ["server.js"] });
      expect(adapter.readServer(written, name)).toMatchObject({ status: "valid", entry: { command: "node", args: ["server.js"] }, otherServersCount: 1 });
      expect(adapter.readServer(written, "unrelated").status).toBe("valid");
      const removed = adapter.removeServer(written, name);
      expect(removed.removed).toBe(true);
      expect(adapter.readServer(removed.content, name).status).toBe("not_configured");
      expect(adapter.readServer(removed.content, "unrelated").status).toBe("valid");
    });
  });
}
