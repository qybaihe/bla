import { describe, expect, it, vi } from "vitest";
import { existsSync, mkdtempSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { BUN_TRAILER, generateBunStandaloneDecoyGraph } from "../src/shields/formats/bun-standalone.js";
import { SeededPrng } from "../src/core/prng.js";

/**
 * S4b: `plannedArtifactWrites` read the whole native input with
 * `readFileSync` merely to answer two boolean questions (Bun carrier
 * preserved? EOF-append hazard?). Both detectors are head+tail probes:
 * Mach-O/PE headers at the front, Deno/PyInstaller/ZIP-SFX markers in the
 * last 64 KiB, Bun appended trailers at EOF (embedded sentinels kept by a
 * streaming scan). The planner must classify identically while never
 * materialising the whole artifact — a multi-hundred-MiB native binary
 * must not be buffered by the MCP server before the confirmation prompt.
 *
 * Read-size evidence: `node:fs` is partially mocked to count bytes handed
 * back by whole-file `readFileSync` calls for the probed paths. Ranged
 * `readSync` on an open descriptor is the bounded path and is not counted.
 */

const wholeFileReadBytes = new Map<string, number>();

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return {
    ...actual,
    readFileSync: ((path: unknown, ...rest: unknown[]) => {
      const bytes = (actual.readFileSync as (...a: unknown[]) => Buffer)(path, ...rest);
      const key = String(path);
      wholeFileReadBytes.set(key, (wholeFileReadBytes.get(key) ?? 0) + bytes.length);
      return bytes;
    }) as typeof actual.readFileSync,
  };
});

const { handleMcpRequest } = await import("../src/mcp/server.js");

const tempDirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-mcp-tailprobe-"));
  tempDirs.push(dir);
  return dir;
}

function buildSignedPe64Fixture(): Buffer {
  const buffer = Buffer.alloc(512);
  buffer.write("MZ", 0, "ascii");
  const peOffset = 0x80;
  buffer.writeUInt32LE(peOffset, 0x3c);
  buffer.write("PE\0\0", peOffset, "ascii");
  buffer.writeUInt16LE(0x8664, peOffset + 4);
  buffer.writeUInt16LE(1, peOffset + 6);
  buffer.writeUInt16LE(240, peOffset + 20);
  buffer.writeUInt16LE(0x0022, peOffset + 22);
  const optionalHeader = peOffset + 24;
  buffer.writeUInt16LE(0x020b, optionalHeader);
  buffer.writeUInt32LE(16, optionalHeader + 108);
  buffer.writeUInt32LE(384, optionalHeader + 144); // DataDirectory[4] VA — Authenticode present
  buffer.writeUInt32LE(128, optionalHeader + 148);
  return buffer;
}

async function callProtect(args: Record<string, unknown>) {
  const res = await handleMcpRequest({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "bla_protect", arguments: args },
  });
  expect(res?.error).toBeUndefined();
  return res!.result as {
    isError: boolean;
    structuredContent: {
      readonly [key: string]: unknown;
      status?: string;
      wouldOverwrite?: readonly string[];
    };
  };
}

describe("MCP native write planning uses bounded tail probes", () => {
  it("classifies a signed PE on a sparse 600 MiB file without whole-file reads", async () => {
    const dir = tempDir();
    const input = join(dir, "signed.exe");
    const output = join(dir, "out.exe");
    const snapshot = `${output}.bunfs-snapshot`;
    writeFileSync(input, buildSignedPe64Fixture());
    truncateSync(input, 600 * 1024 * 1024);
    writeFileSync(snapshot, "SENTINEL", "utf8");
    wholeFileReadBytes.clear();

    const refused = await callProtect({
      input_path: input,
      output_path: output,
      intensity: "stealth",
      seed: "mcp-tailprobe-signed",
    });

    expect(refused.isError).toBe(true);
    expect(refused.structuredContent.status).toBe("confirmation_required");
    expect(refused.structuredContent.wouldOverwrite).toEqual([snapshot]);
    expect(wholeFileReadBytes.get(input) ?? 0).toBe(0);
  }, 300_000);

  it("detects an appended Bun trailer at EOF on a sparse 600 MiB file", async () => {
    const dir = tempDir();
    const input = join(dir, "bunapp");
    const output = join(dir, "out-app");
    const snapshot = `${output}.bunfs-snapshot`;
    const elfHead = Buffer.alloc(256, 0);
    elfHead.write("\x7fELF", 0, "latin1");
    writeFileSync(input, elfHead);
    truncateSync(input, 600 * 1024 * 1024);
    const graph = generateBunStandaloneDecoyGraph(new SeededPrng("tailprobe"), "stealth").buffer;
    const { appendFileSync } = await import("node:fs");
    appendFileSync(input, graph);
    expect(Buffer.from("\n---- Bun! ----\n", "latin1").equals(BUN_TRAILER)).toBe(true);
    writeFileSync(snapshot, "SENTINEL", "utf8");
    if (!existsSync(snapshot)) throw new Error("snapshot fixture missing");
    wholeFileReadBytes.clear();

    const refused = await callProtect({
      input_path: input,
      output_path: output,
      intensity: "stealth",
      seed: "mcp-tailprobe-bun",
    });

    expect(refused.isError).toBe(true);
    expect(refused.structuredContent.status).toBe("confirmation_required");
    expect(refused.structuredContent.wouldOverwrite).toEqual([snapshot]);
    expect(wholeFileReadBytes.get(input) ?? 0).toBe(0);
  }, 300_000);
});

describe("cleanup", () => {
  it("removes temp dirs", () => {
    for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
  });
});
