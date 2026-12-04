import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { handleMcpRequest } from "../src/mcp/server.js";

const tempDirs: string[] = [];
afterEach(() => {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

async function call(name: string, args: Record<string, unknown>) {
  const res = await handleMcpRequest({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name, arguments: args },
  });
  expect(res?.error).toBeUndefined();
  return res!.result as {
    isError: boolean;
    structuredContent: {
      readonly [key: string]: unknown;
      status?: string;
      wouldOverwrite?: readonly string[];
      writeReceipt?: Record<string, unknown>;
    };
  };
}

describe("bla_init uses the confirm_overwrite boundary when it clobbers a config", () => {
  it("creates a fresh config without demanding confirmation", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-mcp-init-new-"));
    tempDirs.push(dir);
    const configPath = join(dir, "bla.config.json");

    const ok = await call("bla_init", { directory: dir });

    expect(ok.isError).toBe(false);
    expect(existsSync(configPath)).toBe(true);
    expect(ok.structuredContent.writeReceipt).toEqual({
      status: "written",
      wrote: [configPath],
      overwrote: [],
      confirmed: false,
    });
  });

  it("refuses to overwrite an existing config without confirm_overwrite", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-mcp-init-gate-"));
    tempDirs.push(dir);
    const configPath = join(dir, "bla.config.json");
    writeFileSync(configPath, JSON.stringify({ seed: "keep-this-seed" }), "utf8");
    const before = readFileSync(configPath, "utf8");

    const refused = await call("bla_init", { directory: dir, overwrite: true });

    expect(refused.isError).toBe(true);
    expect(refused.structuredContent.status).toBe("confirmation_required");
    expect(refused.structuredContent.wouldOverwrite).toEqual([configPath]);
    expect(readFileSync(configPath, "utf8")).toBe(before);
  });

  it("overwrites once confirm_overwrite is given", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-mcp-init-ok-"));
    tempDirs.push(dir);
    const configPath = join(dir, "bla.config.json");
    writeFileSync(configPath, JSON.stringify({ seed: "keep-this-seed" }), "utf8");

    const ok = await call("bla_init", {
      directory: dir,
      overwrite: true,
      confirm_overwrite: true,
    });

    expect(ok.isError).toBe(false);
    const after = JSON.parse(readFileSync(configPath, "utf8")) as { seed?: string };
    expect(typeof after.seed).toBe("string");
    expect(after.seed).not.toBe("keep-this-seed");
    expect(ok.structuredContent.writeReceipt).toEqual({
      status: "written",
      wrote: [configPath],
      overwrote: [configPath],
      confirmed: true,
    });
  });

  it("stays confirmation-free when overwrite is not needed (usable seed)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-mcp-init-noop-"));
    tempDirs.push(dir);
    // First call creates a config with a fresh, usable seed.
    await call("bla_init", { directory: dir });
    const configPath = join(dir, "bla.config.json");
    const before = readFileSync(configPath, "utf8");

    const again = await call("bla_init", { directory: dir });

    expect(again.isError).toBe(false);
    expect(again.structuredContent.writeReceipt).toBeUndefined();
    expect(readFileSync(configPath, "utf8")).toBe(before);
  });
});
