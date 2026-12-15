import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  blaEsbuildPlugin,
  blaRollupPlugin,
  BlaWebpackPlugin,
} from "../src/bundler/index.js";

/**
 * Bundler skips used to surface only via `console.warn`: invisible to
 * Rollup/Vite diagnostic pipelines, Webpack's compilation warnings, and
 * esbuild's structured result. A chunk that shipped unshielded must also
 * land in the host build tool's own diagnostic channel — without changing
 * the fail-open default (`failBuildOnError` stays false; the build still
 * passes the chunk through, but the host now knows and shows it).
 */

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function captureConsoleWarn<T>(fn: () => T): T {
  const original = console.warn;
  console.warn = () => undefined;
  try {
    return fn();
  } finally {
    console.warn = original;
  }
}

describe("bundler skips reach host diagnostics", () => {
  it("Rollup: this.warn receives the skip summary at generateBundle", () => {
    const plugin = blaRollupPlugin({ seed: "host-diag-rollup" });
    const output = { format: "es" };
    const hostWarnings: string[] = [];
    const ctx = {
      warn: (warning: unknown) => {
        hostWarnings.push(
          typeof warning === "string" ? warning : String((warning as { message?: unknown })?.message ?? warning),
        );
      },
      emitFile: () => "map",
    };
    captureConsoleWarn(() => {
      plugin.renderChunk.call(ctx, "function ( {", { fileName: "broken.js" }, output);
      plugin.generateBundle.call(ctx, output, {});
    });
    expect(hostWarnings.some((w) => w.includes("UNPROTECTED"))).toBe(true);
    expect(hostWarnings.some((w) => w.includes("broken.js"))).toBe(true);
  });

  it("Webpack: compilation.warnings receives the skip summary as an Error", () => {
    const plugin = new BlaWebpackPlugin({ seed: "host-diag-webpack" });
    let processAssets: ((assets: Record<string, { source: () => string }>) => void) | undefined;
    const compilation = {
      warnings: [] as Error[],
      hooks: {
        processAssets: {
          tap: (
            _opts: { name: string; stage: number },
            cb: (assets: Record<string, { source: () => string }>) => void,
          ) => {
            processAssets = cb;
          },
        },
      },
      updateAsset: () => undefined,
      emitAsset: () => undefined,
      deleteAsset: () => undefined,
      getAsset: () => undefined,
    };
    const assets: Record<string, { source: () => string }> = {
      "broken.js": { source: () => "function ( {" },
    };
    plugin.apply({
      hooks: {
        compilation: {
          tap: (_name: string, cb: (c: typeof compilation) => void) => cb(compilation),
        },
      },
    } as never);
    if (!processAssets) throw new Error("webpack processAssets hook was not registered");
    captureConsoleWarn(() => processAssets!(assets));
    expect(compilation.warnings.length).toBeGreaterThan(0);
    expect(compilation.warnings.every((w) => w instanceof Error)).toBe(true);
    expect(compilation.warnings.some((w) => w.message.includes("UNPROTECTED"))).toBe(true);
  });

  it("esbuild: onEnd result carries warnings for skipped files", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-bundler-hostdiag-"));
    dirs.push(dir);
    const file = join(dir, "broken.js");
    writeFileSync(file, "function ( {\n", "utf8");

    const plugin = blaEsbuildPlugin({ seed: "host-diag-esbuild" }) as unknown as {
      setup(build: {
        onLoad(opts: unknown, cb: (args: { path: string }) => Promise<unknown>): void;
        onEnd(cb: (result: { warnings: unknown[] }) => void): void;
      }): void;
    };
    let onLoad: ((args: { path: string }) => Promise<unknown>) | undefined;
    let onEnd: ((result: { warnings: unknown[] }) => void) | undefined;
    plugin.setup({
      onLoad: (_opts, cb) => {
        onLoad = cb;
      },
      onEnd: (cb) => {
        onEnd = cb;
      },
    });
    if (!onLoad || !onEnd) throw new Error("esbuild plugin did not register onLoad/onEnd");

    const result = { warnings: [] as unknown[] };
    await captureConsoleWarn(async () => {
      await onLoad!({ path: file });
      onEnd!(result);
    });
    expect(result.warnings.length).toBeGreaterThan(0);
    expect(JSON.stringify(result.warnings)).toContain("broken.js");
  });
});
