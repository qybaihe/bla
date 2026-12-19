import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runSetup, runUninstall } from "../src/setup/setup.js";
const roots: string[] = [];
function home() { const root = mkdtempSync(join(tmpdir(), "bla-signature-owner-")); roots.push(root); return root; }
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });
const foreign = [
  { command: "node", args: ["/other/dist/cli.js", "mcp"] },
  { command: "node", args: ["/other/src/cli.ts", "mcp"] },
  { command: "npx", args: ["-y", "not-bla-agents@1.0.0", "mcp"] },
  { command: "node", args: ["server.js", "bla-agents"] },
  { command: "npx", args: ["-y", "bla-shield-helper", "mcp"] },
  { command: "/usr/local/bin/bla", args: ["--serve"] },
  { command: "bla", args: [] },
];
describe("MCP registration ownership", () => {
  it.each(foreign)("preserves unrelated registrations during setup: %j", (entry) => {
    const root = home(); const path = join(root, ".claude.json");
    const original = JSON.stringify({ mcpServers: { bla: entry } });
    writeFileSync(path, original);
    expect(runSetup({ homeDir: root, clientIds: ["claude_code"], yes: true }).status).toBe("conflict");
    expect(readFileSync(path, "utf8")).toBe(original);
  });
  it.each(foreign)("preserves unrelated registrations during uninstall: %j", (entry) => {
    const root = home(); const path = join(root, ".claude.json");
    const original = JSON.stringify({ mcpServers: { bla: entry } });
    writeFileSync(path, original);
    const result = runUninstall({ homeDir: root, clientIds: ["claude_code"] });
    expect(result.removedClients).toEqual([]);
    expect(result.conflicts).toHaveLength(1);
    expect(readFileSync(path, "utf8")).toBe(original);
  });
  it("upgrades an exact package registration without an install manifest", () => {
    const root = home();
    writeFileSync(join(root, ".claude.json"), JSON.stringify({ mcpServers: { bla: { command: "npx", args: ["-y", "bla-agents@3.1.0", "mcp"] } } }));
    expect(runSetup({ homeDir: root, clientIds: ["claude_code"], yes: true }).status).toBe("applied");
  });
  it("upgrades and removes a manifest-less global bla mcp registration without force", () => {
    const root = home();
    const path = join(root, ".claude.json");
    writeFileSync(path, JSON.stringify({ mcpServers: { bla: { command: "bla", args: ["mcp"] } } }));
    expect(runSetup({ homeDir: root, clientIds: ["claude_code"], yes: true }).status).toBe("applied");
    expect(JSON.parse(readFileSync(path, "utf8")).mcpServers.bla.command).toBe("npx");

    const uninstalled = home();
    const uninstallPath = join(uninstalled, ".claude.json");
    writeFileSync(uninstallPath, JSON.stringify({ mcpServers: { bla: { command: "bla", args: ["mcp"] } } }));
    const result = runUninstall({ homeDir: uninstalled, clientIds: ["claude_code"] });
    expect(result.removedClients).toEqual(["claude_code"]);
    expect(result.conflicts).toEqual([]);
    expect(JSON.parse(readFileSync(uninstallPath, "utf8")).mcpServers?.bla).toBeUndefined();
  });
  it("retains manifest ownership for explicitly installed custom commands", () => {
    const root = home();
    expect(runSetup({ homeDir: root, clientIds: ["claude_code"], yes: true, mcpCommand: "node", mcpArgs: ["/my/dist/cli.js", "mcp"] }).status).toBe("applied");
    expect(runSetup({ homeDir: root, clientIds: ["claude_code"], yes: true }).status).toBe("applied");
  });
});
