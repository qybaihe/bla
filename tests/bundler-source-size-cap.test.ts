import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { blaEsbuildPlugin, MAX_BUNDLER_SOURCE_BYTES } from "../src/bundler/index.js";
import { InvalidJavaScriptCarrierError } from "../src/shields/javascript/ast-shield.js";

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

function esbuildHooks(options: Parameters<typeof blaEsbuildPlugin>[0] = {}): {
  load: (args: { path: string }) => Promise<EsbuildLoadResult | null>;
  end: () => void;
} {
  const plugin = blaEsbuildPlugin({ seed: "size-cap", ...options }) as unknown as {
    setup(build: FakeBuild): void;
  };
  let onLoad: ((args: { path: string }) => Promise<EsbuildLoadResult | null>) | undefined;
  let onEnd: (() => void) | undefined;
  plugin.setup({
    onLoad(_opts, cb) {
      onLoad = cb;
    },
    onEnd(cb) {
      onEnd = cb;
    },
  });
  if (!onLoad) throw new Error("esbuild plugin did not register onLoad");
  return { load: onLoad, end: () => onEnd?.() };
}

describe("the esbuild plugin bounds the source it buffers", () => {
  it("passes a chunk above the ceiling through unshielded and says why", async () => {
    const dir = createTempDir();
    const file = join(dir, "huge.js");
    writeFileSync(file, `export const pad = "${"x".repeat(4096)}";\n`, "utf8");
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

    const result = await esbuildHooks({ maxSourceBytes: 1024 }).load({ path: file });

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
      esbuildHooks({ maxSourceBytes: 1024, failBuildOnError: true }).load({ path: file }),
    ).rejects.toThrow(/shield ceiling/);
  });

  it("rethrows the original transform error when failBuildOnError is set", async () => {
    const dir = createTempDir();
    const file = join(dir, "broken.js");
    writeFileSync(file, "function ( {\n", "utf8");

    const failure = await esbuildHooks({ failBuildOnError: true }).load({ path: file }).then(
      () => null,
      (err: unknown) => err,
    );

    expect(failure).toBeInstanceOf(InvalidJavaScriptCarrierError);
    expect((failure as Error).stack).toContain("ast-shield");
  });

  it("groups oversized files under one ceiling reason in the build-end summary", async () => {
    const dir = createTempDir();
    const first = join(dir, "chunk-a.js");
    const second = join(dir, "chunk-b.js");
    writeFileSync(first, `export const a = "${"x".repeat(2048)}";\n`, "utf8");
    writeFileSync(second, `export const b = "${"y".repeat(4096)}";\n`, "utf8");
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const hooks = esbuildHooks({ maxSourceBytes: 1024 });

    expect(await hooks.load({ path: first })).toBeNull();
    expect(await hooks.load({ path: second })).toBeNull();
    hooks.end();

    const messages = warn.mock.calls.map((call) => String(call[0]));
    const perFile = messages.filter((m) => m.includes("skipped protection for"));
    expect(perFile).toHaveLength(2);
    expect(perFile[0]).toContain("source is 2069 bytes, above the 1024-byte shield ceiling");
    expect(perFile[1]).toContain("source is 4117 bytes, above the 1024-byte shield ceiling");

    const summary = messages.find((m) => m.includes("UNPROTECTED"));
    expect(summary).toBeDefined();
    expect(summary).toContain("2 chunk(s) shipped UNPROTECTED");
    expect(summary).toContain("(source above the 1024-byte shield ceiling, failBuildOnError is false)");
    expect(summary).not.toContain("source is ");
  });

  it("still shields a source under the ceiling", async () => {
    const dir = createTempDir();
    const file = join(dir, "small.js");
    const source = "export function unlock(token) { return token === 'KEY'; }\n";
    writeFileSync(file, source, "utf8");

    const result = await esbuildHooks().load({ path: file });

    expect(result).not.toBeNull();
    expect(result!.contents).not.toBe(source);
    expect(MAX_BUNDLER_SOURCE_BYTES).toBeGreaterThan(1024);
  });
});
