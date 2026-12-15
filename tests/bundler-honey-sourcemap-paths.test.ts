import { describe, expect, it, vi } from "vitest";
import { BlaWebpackPlugin, blaVitePlugin } from "../src/bundler/index.js";

/**
 * Two ways the honey source map could disappear without a word:
 *  - the Rollup/Vite honey map URL was built from the map's basename, so a
 *    chunk in a subdirectory pointed at a map path that does not exist;
 *  - the Webpack honey map was emitted only when the compilation could update
 *    an existing asset or had `emitAsset`, and was dropped silently otherwise.
 */

describe("the honey source map keeps the path of the chunk it belongs to", () => {
  it("keeps the chunk's subdirectory in the sourcemap base URL", () => {
    const plugin = blaVitePlugin({ intensity: "balanced", seed: "honey-path" });
    const outputOptions = { sourcemap: true, sourcemapBaseUrl: "https://cdn.example/maps/" };
    const rendered = plugin.renderChunk(
      `export function verifyToken(t) { return t === "secret"; }`,
      { fileName: "assets/index-abc123.js" },
      outputOptions,
    );
    expect(rendered).not.toBeNull();
    const chunk = { type: "chunk" as const, fileName: "assets/index-abc123.js", ...rendered! };
    const emitFile = vi.fn(() => "map");

    plugin.generateBundle.call({ emitFile }, outputOptions, { [chunk.fileName]: chunk });

    expect(emitFile).toHaveBeenCalledWith(
      expect.objectContaining({ fileName: "assets/index-abc123.js.map" }),
    );
    expect(chunk.code).toContain("https://cdn.example/maps/assets/index-abc123.js.map");
  });

  it("keeps a chunk at the bundle root pointing at the root map", () => {
    const plugin = blaVitePlugin({ intensity: "balanced", seed: "honey-root" });
    const outputOptions = { sourcemap: true, sourcemapBaseUrl: "https://cdn.example/maps/" };
    const rendered = plugin.renderChunk(
      `export function verifyToken(t) { return t === "secret"; }`,
      { fileName: "index.js" },
      outputOptions,
    );
    expect(rendered).not.toBeNull();
    const chunk = { type: "chunk" as const, fileName: "index.js", ...rendered! };
    const emitFile = vi.fn(() => "map");

    plugin.generateBundle.call({ emitFile }, outputOptions, { [chunk.fileName]: chunk });

    expect(chunk.code).toContain("https://cdn.example/maps/index.js.map");
  });
});

describe("the Webpack plugin reports a honey map it could not emit", () => {
  it("does not drop the honey map silently when the compilation cannot emit assets", () => {
    const assets: Record<string, { source: () => string; size: () => number }> = {
      "main.bundle.js": {
        source: () => `function calc(x) { return x + 1; }`,
        size: () => 33,
      },
    };
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

    const plugin = new BlaWebpackPlugin({ intensity: "stealth", seed: "wp-honey" });
    plugin.apply({
      hooks: {
        compilation: {
          tap: (_name, cb) => {
            cb({
              hooks: {
                processAssets: {
                  tap: (_opts, fn) => fn(assets),
                },
              },
              updateAsset: (name, newSource) => {
                assets[name] = newSource;
              },
              // No `emitAsset`: the honey map cannot be written.
            });
          },
        },
      },
    });

    const messages = warn.mock.calls.map((call) => String(call[0]));
    expect(
      messages.some((m) => m.includes("main.bundle.js.map") && m.includes("could not")),
    ).toBe(true);
  });
});
