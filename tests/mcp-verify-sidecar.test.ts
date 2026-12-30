import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { handleMcpRequest, BLA_MCP_TOOLS } from "../src/mcp/server.js";
import { bindWasmSidecarEntanglement } from "../src/shields/runtime/sidecar-entangle.js";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-mcp-verify-sidecar-"));
  dirs.push(dir);
  return dir;
}

const WASM = Buffer.from([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x11, 0x01, 0x0d, 0x63, 0x6f, 0x6d, 0x70,
  0x75, 0x74, 0x65, 0x5f, 0x73, 0x63, 0x6f, 0x72,
  0x65, 0x00, 0x00,
  0x0a, 0x0c, 0x01, 0x0a, 0x00, 0x20, 0x00, 0x41,
  0x2a, 0x6c, 0x41, 0x07, 0x6a, 0x0b,
]);

async function callSidecar(args: Record<string, unknown>) {
  const response = await handleMcpRequest({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "bla_verify_sidecar", arguments: args },
  });
  expect(response?.error).toBeUndefined();
  return response!.result as {
    isError: boolean;
    structuredContent: Record<string, unknown>;
  };
}

function boundArtifact(entryName = "core.wasm") {
  const base = scratch();
  const entryDir = join(base, "entry");
  const sidecarDir = join(base, "sidecars");
  mkdirSync(entryDir, { recursive: true });
  mkdirSync(sidecarDir, { recursive: true });
  const bound = bindWasmSidecarEntanglement({
    entryPath: entryName,
    sidecarPaths: ["sib.bin"],
    seedTag: "mcp-verify-sidecar",
    entryBytes: WASM,
    sidecarBytes: [Buffer.from("wasm-sidecar\n")],
  });
  const entry = join(entryDir, entryName);
  const sibling = join(sidecarDir, "sib.bin");
  writeFileSync(entry, bound.bytes);
  writeFileSync(sibling, "wasm-sidecar\n");
  return { entry, entryDir, sidecarDir, sibling };
}

describe("MCP bla_verify_sidecar", () => {
  it("is registered as a read-only tool", () => {
    const tool = BLA_MCP_TOOLS.find((entry) => entry.name === "bla_verify_sidecar");
    expect(tool).toBeDefined();
    expect(tool?.annotations).toMatchObject({
      readOnlyHint: true,
      destructiveHint: false,
    });
  });

  it("verifies an intact bound WASM artifact and forwards base_dir", async () => {
    const { entry, entryDir, sidecarDir } = boundArtifact();

    const defaultDir = await callSidecar({ target_path: entry });
    expect(defaultDir.isError).toBe(true);
    expect(defaultDir.structuredContent).toMatchObject({
      ok: false,
      verifier: "wasm-custom-section",
    });

    const withBaseDir = await callSidecar({ target_path: entry, base_dir: sidecarDir });
    expect(withBaseDir.isError).toBe(false);
    expect(withBaseDir.structuredContent).toMatchObject({
      ok: true,
      format: "wasm",
      verifier: "wasm-custom-section",
      entryPath: entry,
    });

    // The default base dir is the entry's own directory.
    writeFileSync(join(entryDir, "sib.bin"), "wasm-sidecar\n");
    const sameDir = await callSidecar({ target_path: entry });
    expect(sameDir.isError).toBe(false);
    expect(sameDir.structuredContent).toMatchObject({
      ok: true,
      verifier: "wasm-custom-section",
    });
  });

  it("refuses a tampered sidecar sibling", async () => {
    const { entry, sidecarDir, sibling } = boundArtifact();
    writeFileSync(sibling, "tampered-sidecar\n");

    const result = await callSidecar({ target_path: entry, base_dir: sidecarDir });
    expect(result.isError).toBe(true);
    expect(result.structuredContent).toMatchObject({
      ok: false,
      format: "wasm",
      verifier: "wasm-custom-section",
    });
  });

  it("reports a missing entry", async () => {
    const base = scratch();
    const result = await callSidecar({ target_path: join(base, "missing.wasm") });
    expect(result.isError).toBe(true);
    expect(result.structuredContent).toMatchObject({
      ok: false,
      verifier: "entry-missing",
    });
  });
});
