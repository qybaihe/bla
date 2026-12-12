import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { blaEsbuildPlugin, MAX_BUNDLER_SOURCE_BYTES } from "../src/bundler/index.js";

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
  const dir = mkdtempSync(join(tmpdir(), "bla-bundler-cap-"));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  vi.restoreAllMocks();
});

function loadCallback(options: Parameters<typeof blaEsbuildPlugin>[0] = {}): (args: {
  path: string;
}) => Promise<EsbuildLoadResult | null> {
  const plugin = blaEsbuildPlugin({ seed: "size-cap", ...options }) as unknown as {
    setup(build: FakeBuild): void;
  };
  let onLoad: ((args: { path: string }) => Promise<EsbuildLoadResult | null>) | undefined;
  plugin.setup({
    onLoad(_opts, cb) {
      onLoad = cb;
    },
    onEnd() {
      /* not used */
    },
  });
  if (!onLoad) throw new Error("esbuild plugin did not register onLoad");
  return onLoad;
}

describe("the esbuild plugin bounds the source it buffers", () => {
  it("passes a chunk above the ceiling through unshielded and says why", async () => {
    const dir = createTempDir();
    const file = join(dir, "huge.js");
    writeFileSync(file, `export const pad = "${"x".repeat(4096)}";\n`, "utf8");
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

    const result = await loadCallback({ maxSourceBytes: 1024 })({ path: file });

    expect(result).toBeNull();
    const messages = warn.mock.calls.map((call) => String(call[0]));
    expect(messages.some((m) => m.includes("[bla-shield] skipped protection for") && m.includes("shield ceiling"))).toBe(true);
  });

  it("fails the build instead of skipping when failBuildOnError is set", async () => {
    const dir = createTempDir();
    const file = join(dir, "huge.js");
    writeFileSync(file, `export const pad = "${"x".repeat(4096)}";\n`, "utf8");
    vi.spyOn(console, "warn").mockImplementation(() => {});

    await expect(
      loadCallback({ maxSourceBytes: 1024, failBuildOnError: true })({ path: file }),
    ).rejects.toThrow(/shield ceiling/);
  });

  it("still shields a source under the ceiling", async () => {
    const dir = createTempDir();
    const file = join(dir, "small.js");
    const source = "export function unlock(token) { return token === 'KEY'; }\n";
    writeFileSync(file, source, "utf8");

    const result = await loadCallback()({ path: file });

    expect(result).not.toBeNull();
    expect(result!.contents).not.toBe(source);
    expect(MAX_BUNDLER_SOURCE_BYTES).toBeGreaterThan(1024);
  });
});
