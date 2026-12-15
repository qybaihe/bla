import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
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

// `stat` understates the size, as if the file grew after the ceiling check.
vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return {
    ...actual,
    stat: async (path: string) => {
      const stats = await actual.stat(path);
      return { ...stats, size: 16 };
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

describe("the esbuild plugin enforces its ceiling on the descriptor it reads", () => {
  it("skips a source whose real size is above the ceiling even when stat understates it", async () => {
    const dir = createTempDir();
    const file = join(dir, "grown.js");
    writeFileSync(file, `export const pad = "${"x".repeat(8192)}";\n`, "utf8");

    vi.spyOn(console, "warn").mockImplementation(() => {});

    const result = await esbuildLoad({ maxSourceBytes: 1024 })({ path: file });

    expect(result).toBeNull();
    const messages = vi.mocked(console.warn).mock.calls.map((call) => String(call[0]));
    expect(
      messages.some((m) => m.includes("[bla-shield] skipped protection for") && m.includes("shield ceiling")),
    ).toBe(true);
  });
});
