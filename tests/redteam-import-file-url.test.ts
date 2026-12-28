import { describe, expect, it } from "vitest";
import { pathToFileURL } from "node:url";
import { join } from "node:path";

/**
 * The red-team harness loads BLA/REA modules with `await import(join(...))`.
 * On Windows a bare absolute path is not a valid ESM specifier
 * (`ERR_UNSUPPORTED_ESM_URL_SCHEME ... Received protocol 'd:'`), so `loadBla()`
 * and every `loadReaProbes()` import fails on a Windows runner. Imports must go
 * through `pathToFileURL(...).href`.
 */
describe("red-team harness imports are file-URL safe on Windows", () => {
  it("loadBla() loads the built BLA modules on every platform", async () => {
    const { loadBla } = await import("../scripts/redteam/lib/samples.mjs");
    const bla = await loadBla();
    expect(typeof bla.protectWasmBinary).toBe("function");
    expect(typeof bla.transformJavaScriptWithBlaShield).toBe("function");
    expect(typeof bla.SeededPrng).toBe("function");
  });

  it("samples.mjs does not pass a bare absolute path to dynamic import", async () => {
    const { readFileSync } = await import("node:fs");
    const src = readFileSync(join(process.cwd(), "scripts/redteam/lib/samples.mjs"), "utf8");
    expect(src).not.toMatch(/await import\(\s*join\(/);
  });

  it("probes.mjs resolves REA dist modules through a file URL", async () => {
    const { readFileSync } = await import("node:fs");
    const src = readFileSync(join(process.cwd(), "scripts/redteam/lib/probes.mjs"), "utf8");
    expect(src).not.toMatch(/await import\(\s*resolveReaDist\(/);
    expect(src).not.toMatch(/await import\(\s*\n?\s*resolveReaDist\(/);
  });

  it("pathToFileURL produces a specifier Node can import on this platform", async () => {
    const url = pathToFileURL(join(process.cwd(), "scripts/redteam/lib/paths.mjs")).href;
    expect(url.startsWith("file:")).toBe(true);
    const mod = await import(url);
    expect(typeof mod.resolveReaDist).toBe("function");
  });
});
