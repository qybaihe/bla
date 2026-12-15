import { describe, expect, it } from "vitest";
import { BlaWebpackPlugin } from "../src/bundler/index.js";

// SF-07: a `sourceMappingURL` comment is attacker-controlled text. Paths that
// escape the compilation (leading `..` segments or absolute paths) must never
// reach deleteAsset/emitAsset. Legitimate sibling maps keep working.
function runWebpack(mapUrl: string) {
  const plugin = new BlaWebpackPlugin({ honeySourceMap: false });
  let tapFn: ((assets: Record<string, unknown>) => void) | null = null;
  const deleted: string[] = [];
  plugin.apply({
    hooks: {
      compilation: {
        tap: (_name: string, cb: (compilation: unknown) => void) => {
          cb({
            hooks: { processAssets: { tap: (_o: unknown, fn: (a: Record<string, unknown>) => void) => { tapFn = fn; } } },
            updateAsset: () => {},
            deleteAsset: (n: string) => { deleted.push(n); },
            emitAsset: () => {},
            getAsset: () => undefined,
          });
        },
      },
    },
  } as never);
  const assets = {
    "sub/app.js": { source: () => `const a=1;\n//# sourceMappingURL=${mapUrl}`, size: () => 44 },
    "sub/app.js.map": { source: () => "{}", size: () => 2 },
    "outside.map": { source: () => "{}", size: () => 2 },
    "../outside.map": { source: () => "{}", size: () => 2 },
  };
  (tapFn as ((a: Record<string, unknown>) => void) | null)?.(assets);
  return { deleted, assets };
}

describe("webpack declared sourcemap confinement", () => {
  it("never deletes through a parent-escaping sourceMappingURL", () => {
    const { deleted } = runWebpack("../../outside.map");
    expect(deleted.some((d) => d.includes(".."))).toBe(false);
    expect(deleted).toEqual(["sub/app.js.map"]);
  });

  it("never deletes through an absolute sourceMappingURL", () => {
    const { deleted } = runWebpack("/outside.map");
    expect(deleted.some((d) => d.startsWith("/"))).toBe(false);
    expect(deleted).toEqual(["sub/app.js.map"]);
  });

  it("still removes the legitimate sibling map", () => {
    const { deleted, assets } = runWebpack("./app.js.map");
    expect(deleted).toContain("sub/app.js.map");
    expect(Object.keys(assets)).not.toContain("sub/app.js.map");
  });
});
