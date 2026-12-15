import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverHardenTargets } from "../src/engine/harden.js";
import { handleMcpRequest } from "../src/mcp/server.js";

const roots: string[] = [];

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function fixture(): string {
  const root = mkdtempSync(join(tmpdir(), "bla-discover-filter-"));
  roots.push(root);
  mkdirSync(join(root, "dist"), { recursive: true });
  writeFileSync(join(root, "dist", "app.js"), "module.exports = 1;\n", "utf8");
  writeFileSync(join(root, "dist", "app.wasm"), Buffer.from([0x00, 0x61, 0x73, 0x6d]), "utf8");
  return root;
}

describe("artifact discovery format filters", () => {
  it("keeps only the requested protectable formats", () => {
    const root = fixture();
    const report = discoverHardenTargets(root, { formats: ["javascript"] });
    expect(report.artifacts.map((artifact) => artifact.format)).toEqual(["javascript"]);
    expect(report.artifacts.map((artifact) => artifact.relativePath)).toEqual(["dist/app.js"]);
  });

  it("reports an exact excluded count", () => {
    const root = fixture();
    const report = discoverHardenTargets(root, {
      formats: ["javascript"],
      exclude: ["dist/app.js"],
    });
    expect(report.artifacts).toEqual([]);
    expect(report.excluded).toEqual(["dist/app.js"]);
    expect(report.excludedCount).toBe(1);
  });

  it("exposes the filter and excluded count through MCP", async () => {
    const root = fixture();
    const response = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "bla_discover",
        arguments: {
          directory: root,
          formats: ["javascript"],
          exclude: ["dist/app.js"],
        },
      },
    });
    expect(response?.result).toMatchObject({
      isError: false,
      structuredContent: {
        artifacts: [],
        excluded: ["dist/app.js"],
        excludedCount: 1,
      },
    });
  });

  it("rejects an unknown format through MCP", async () => {
    const root = fixture();
    const response = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "bla_discover",
        arguments: { directory: root, formats: ["not-a-format"] },
      },
    });
    expect(response?.error).toMatchObject({ code: -32602 });
    expect(JSON.stringify(response?.error)).toContain("must be one of");
  });
});
