import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import type * as FsPromises from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { blaEsbuildPlugin } from "../src/bundler/index.js";

/**
 * The esbuild plugin buffers the whole source to shield it, so it caps the
 * amount it reads. The cap used to be enforced with a `stat` that was taken
 * before the file was opened: a source that grew in between was read in full
 * anyway, so the advertised ceiling did not bound the buffer.
 *
 * The cap has to be enforced on the descriptor the bytes come from, so the
 * size the plugin trusts is the size of the file it actually reads.
 */

const handleControl = {
  shortReadAfterFirst: false,
  maxChunkBytes: Number.POSITIVE_INFINITY,
  readCalls: 0,
  closeCalls: 0,
};

vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return {
    ...actual,
    open: async (...args: Parameters<typeof actual.open>) => {
      const real = await actual.open(...args);
      return {
        ...real,
        stat: () => real.stat(),
        read: async (
          buffer: Buffer,
          offset: number,
          length: number,
          position: number,
        ) => {
          handleControl.readCalls += 1;
          if (handleControl.shortReadAfterFirst && handleControl.readCalls > 1) {
            return { bytesRead: 0, buffer };
          }
          const chunk = Math.min(length, handleControl.maxChunkBytes);
          return real.read(buffer, offset, chunk, position);
        },
        close: async () => {
          handleControl.closeCalls += 1;
          await real.close();
        },
      } as unknown as FsPromises.FileHandle;
    },
  };
});

interface EsbuildLoadResult {
  readonly contents: string;
  readonly loader: string;
}

interface FakeBuild {
  onLoad(
    opts: { filter: RegExp },
    cb: (args: { path: string }) => Promise<EsbuildLoadResult | null>,
  ): void;
  onEnd(cb: () => void): void;
}

const tempDirs: string[] = [];
function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-bundler-race-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  handleControl.shortReadAfterFirst = false;
  handleControl.maxChunkBytes = Number.POSITIVE_INFINITY;
  handleControl.readCalls = 0;
  handleControl.closeCalls = 0;
  vi.restoreAllMocks();
});

function esbuildLoad(options: Parameters<typeof blaEsbuildPlugin>[0] = {}): (args: {
  path: string;
}) => Promise<EsbuildLoadResult | null> {
  const plugin = blaEsbuildPlugin({ seed: "read-ceiling", ...options }) as unknown as {
    setup(build: FakeBuild): void;
  };
  let onLoad: ((args: { path: string }) => Promise<EsbuildLoadResult | null>) | undefined;
  plugin.setup({
    onLoad(_opts, cb) {
      onLoad = cb;
    },
    onEnd() {},
  });
  if (!onLoad) throw new Error("esbuild plugin did not register onLoad");
  return (args) => onLoad!(args);
}

function warnings(): string[] {
  return vi.mocked(console.warn).mock.calls.map((call) => String(call[0]));
}

describe("the esbuild plugin enforces its ceiling on the descriptor it reads", () => {
  it("skips a source above the ceiling from handle.stat without reading or calling path stat", async () => {
    const dir = createTempDir();
    const file = join(dir, "grown.js");
    writeFileSync(file, `export const pad = "${"x".repeat(8192)}";\n`, "utf8");

    const pathStat = vi.spyOn(await import("node:fs/promises"), "stat");
    vi.spyOn(console, "warn").mockImplementation(() => {});

    const result = await esbuildLoad({ maxSourceBytes: 1024 })({ path: file });

    expect(result).toBeNull();
    expect(pathStat).not.toHaveBeenCalled();
    expect(handleControl.readCalls).toBe(0);
    expect(handleControl.closeCalls).toBe(1);
    expect(
      warnings().some((m) => m.includes("[bla-shield] skipped protection for") && m.includes("shield ceiling")),
    ).toBe(true);
  });

  it("skips a source that shrinks mid-read and still closes the descriptor", async () => {
    const dir = createTempDir();
    const file = join(dir, "shrinking.js");
    writeFileSync(file, `export const value = "${"y".repeat(256)}";\n`, "utf8");
    handleControl.maxChunkBytes = 32;
    handleControl.shortReadAfterFirst = true;
    vi.spyOn(console, "warn").mockImplementation(() => {});

    const result = await esbuildLoad({ maxSourceBytes: 4096 })({ path: file });

    expect(result).toBeNull();
    expect(handleControl.readCalls).toBeGreaterThanOrEqual(2);
    expect(handleControl.closeCalls).toBe(1);
    expect(
      warnings().some((m) => m.includes("source changed while it was being read")),
    ).toBe(true);
  });

  it("reassembles partial descriptor reads into runnable shielded code", async () => {
    const dir = createTempDir();
    const file = join(dir, "chunked.cjs");
    writeFileSync(file, `module.exports = { answer: () => ${"1+".repeat(40)}42 };\n`, "utf8");
    handleControl.maxChunkBytes = 7;

    const result = await esbuildLoad({ maxSourceBytes: 4096 })({ path: file });

    expect(result).not.toBeNull();
    expect(handleControl.readCalls).toBeGreaterThan(10);
    expect(handleControl.closeCalls).toBe(1);
    const mod = { exports: {} as { answer: () => number } };
    new Function("module", "exports", result!.contents)(mod, mod.exports);
    expect(mod.exports.answer()).toBe(82);
  });

  it("handles a zero-byte source and closes its descriptor", async () => {
    const dir = createTempDir();
    const file = join(dir, "empty.js");
    writeFileSync(file, "", "utf8");

    const result = await esbuildLoad({ maxSourceBytes: 1024 })({ path: file });

    expect(result).not.toBeNull();
    expect(handleControl.readCalls).toBe(0);
    expect(handleControl.closeCalls).toBe(1);
  });

  it("skips non-regular sources before opening them", async () => {
    const dir = createTempDir();
    const nonRegular = join(dir, "directory.js");
    mkdirSync(nonRegular);
    vi.spyOn(console, "warn").mockImplementation(() => {});

    const result = await esbuildLoad({ maxSourceBytes: 4096 })({ path: nonRegular });

    expect(result).toBeNull();
    expect(handleControl.readCalls).toBe(0);
    expect(handleControl.closeCalls).toBe(0);
    expect(warnings().some((m) => m.includes("not a regular file"))).toBe(true);
  });

  it("propagates open errors instead of silently skipping unreadable sources", async () => {
    const dir = createTempDir();
    const missing = join(dir, "missing.js");
    await expect(esbuildLoad()({ path: missing })).rejects.toMatchObject({ code: "ENOENT" });
    expect(handleControl.closeCalls).toBe(0);
  });
});
