import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";
import { handleMcpRequest } from "../src/mcp/server.js";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

async function call(args: Record<string, unknown>) {
  const response = await handleMcpRequest({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "bla_verify", arguments: args },
  });
  expect(response?.error).toBeUndefined();
  return response!.result as {
    isError: boolean;
    structuredContent: {
      checks: ReadonlyArray<{ id: string; passed: boolean }>;
      defenseScoreGaps?: ReadonlyArray<{ id: string }>;
    };
  };
}

function boundArtifact(): { entry: string; sibling: string } {
  const base = mkdtempSync(join(tmpdir(), "bla-mcp-sidecar-detect-"));
  dirs.push(base);
  const input = join(base, "in", "app.cjs");
  const entry = join(base, "out", "app.cjs");
  const sibling = join(base, "out", "sib.bin");
  mkdirSync(join(base, "in"), { recursive: true });
  mkdirSync(join(base, "out"), { recursive: true });
  writeFileSync(input, "module.exports = { ok: 1 };\n", "utf8");
  writeFileSync(sibling, "pinned-payload\n", "utf8");
  const protectedRes = protectTarget({
    inputPath: input,
    outputPath: entry,
    intensity: "balanced",
    seed: "mcp-sidecar-detect",
    honeySourceMaps: false,
    sidecarEntangle: true,
    sidecarEntanglePaths: ["sib.bin"],
  });
  expect(protectedRes.sidecarEntangle).toBe(true);
  return { entry, sibling };
}

describe("MCP bla_verify auto-detects sidecar-entangle bindings", () => {
  it("checks a tampered bound sibling when sidecar_entangle_enabled is omitted", async () => {
    const { entry, sibling } = boundArtifact();
    writeFileSync(sibling, "tampered-payload\n", "utf8");

    const result = await call({ target_path: entry });
    expect(result.isError).toBe(true);
    const sidecar = result.structuredContent.checks.find(
      (check) => check.id === "sidecar-sibling-digest-integrity",
    );
    expect(sidecar?.passed).toBe(false);
  });

  it("keeps an intact bound artifact's sidecar credit without metadata", async () => {
    const { entry } = boundArtifact();

    const result = await call({ target_path: entry });
    const sidecar = result.structuredContent.checks.find(
      (check) => check.id === "sidecar-sibling-digest-integrity",
    );
    expect(sidecar?.passed ?? true).toBe(true);
    expect(
      result.structuredContent.defenseScoreGaps?.some(
        (gap) => gap.id === "sidecar-entangle-not-enabled",
      ),
    ).toBe(false);
  });

  it("honours explicit sidecar_entangle_enabled: false and skips detection", async () => {
    const { entry, sibling } = boundArtifact();
    writeFileSync(sibling, "tampered-payload\n", "utf8");

    const result = await call({
      target_path: entry,
      sidecar_entangle_enabled: false,
    });
    expect(
      result.structuredContent.checks.some(
        (check) => check.id === "sidecar-sibling-digest-integrity",
      ),
    ).toBe(false);
    expect(
      result.structuredContent.defenseScoreGaps?.some(
        (gap) => gap.id === "sidecar-entangle-not-enabled",
      ),
    ).toBe(true);
  });
});
