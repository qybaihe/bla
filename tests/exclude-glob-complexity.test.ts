import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { compileExcludeMatcher } from "../src/core/exclude.js";
import { globToRegExp } from "../src/core/sibling-globs.js";
import { handleMcpRequest } from "../src/mcp/server.js";

/**
 * `exclude` patterns come from the project being hardened (`.blarc`,
 * `bla.config.json`, `package.json#bla`), so their shape is attacker-controlled.
 * A star run must collapse into one wildcard: emitting one fragment per `*`
 * chains nested quantifiers, and the matcher then backtracks exponentially on a
 * name that does not match, which hangs `bla_harden` and the MCP server.
 */

describe("compileExcludeMatcher glob cost", () => {
  it("does not backtrack exponentially on a star run that must not match", () => {
    const matcher = compileExcludeMatcher([`dist/${"*".repeat(400)}.js`]);
    const started = Date.now();
    expect(matcher?.("dist/a.ts")).toBe(false);
    expect(Date.now() - started).toBeLessThan(1000);
  }, 5000);

  it("still excludes what the star run does match", () => {
    const matcher = compileExcludeMatcher([`dist/${"*".repeat(400)}.js`]);
    expect(matcher?.("dist/a.js")).toBe(true);
  }, 5000);

  it("keeps the documented glob semantics", () => {
    expect(compileExcludeMatcher(["*.min.js"])?.("dist/app.min.js")).toBe(true);
    expect(compileExcludeMatcher(["*.min.js"])?.("dist/app.js")).toBe(false);
    expect(compileExcludeMatcher(["dist/vendor"])?.("dist/vendor/lib/a.js")).toBe(true);
    expect(compileExcludeMatcher(["dist/vendor"])?.("dist/other/a.js")).toBe(false);
    expect(compileExcludeMatcher(["a/**/b"])?.("a/x/y/b")).toBe(true);
    expect(compileExcludeMatcher(["a/**/b"])?.("a/b")).toBe(true);
    expect(compileExcludeMatcher(["a/**/b"])?.("a/x/y/c")).toBe(false);
    expect(compileExcludeMatcher(["a?c"])?.("abc")).toBe(true);
    expect(compileExcludeMatcher(["src"])?.("src/index.ts")).toBe(true);
    expect(compileExcludeMatcher(["src"])?.("other/src/index.ts")).toBe(true);
    expect(compileExcludeMatcher(["src"])?.("lib/index.ts")).toBe(false);
    expect(compileExcludeMatcher(["./dist/"])?.("dist/a.js")).toBe(true);
    expect(compileExcludeMatcher([])).toBeUndefined();
    expect(compileExcludeMatcher(undefined)).toBeUndefined();
  });

  it("refuses a pattern that chains wildcards inside one segment", () => {
    // `a*a*a*a*x` keeps four chained `[^/]*` fragments, which is the shape the
    // star-run collapse above does not cover. Measured on a failing
    // 200-character segment: 3 chained fragments ≈ 4 ms, 4 ≈ 190 ms, 5 ≈ 8.9 s,
    // and the matcher runs the pattern against every discovered path. Refusing
    // the pattern is cheaper than hanging the scan.
    expect(() => compileExcludeMatcher(["a*a*a*a*x"])).toThrow(/glob pattern too complex/);
    expect(() => globToRegExp("a*a*a*a*x")).toThrow(/glob pattern too complex/);
  });

  it("keeps the widest common pattern and treats a separator as a segment boundary", () => {
    expect(compileExcludeMatcher(["a*a*a*x"])?.("aaax")).toBe(true);
    expect(compileExcludeMatcher(["a*a*a*x"])?.("aaaa")).toBe(false);
    expect(compileExcludeMatcher(["x*x*/y*y*"])?.("xx/yy")).toBe(true);
    // `?` is one character wide and cannot chain into a backtracking loop.
    expect(compileExcludeMatcher(["a?a?a?a?a?x"])?.("a1a2a3a4a5x")).toBe(true);
  });

  it("refuses a pattern that chains globstar segments", () => {
    // A run of `**/` segments compiles to chained `(?:.*/)?` fragments that
    // backtrack exponentially on a path that does not match. The old guard
    // reset its per-segment counter on every `**/`, so the pattern slipped
    // through and hung the exclude matcher.
    expect(() => globToRegExp(`${"**/".repeat(12)}x`)).toThrow(/glob pattern too complex/);
    expect(() => compileExcludeMatcher([`${"**/".repeat(12)}x`])).toThrow(
      /glob pattern too complex/,
    );
  });

  it("keeps a few globstars and normal a/**/b patterns working", () => {
    expect(compileExcludeMatcher(["a/**/b"])?.("a/x/y/b")).toBe(true);
    expect(compileExcludeMatcher(["a/**/b"])?.("a/b")).toBe(true);
    expect(compileExcludeMatcher(["**/**/x"])?.("a/b/x")).toBe(true);
    expect(compileExcludeMatcher(["**/a*b*c*x"])?.("d/a1b2c3x")).toBe(true);
  });

  it("keeps trailing double-star, globstars, collapsed runs and Windows separators working", () => {
    expect(compileExcludeMatcher(["dist/**"])?.("dist/a/b/c.js")).toBe(true);
    expect(compileExcludeMatcher(["a/**/b"])?.("a/x/y/b")).toBe(true);
    expect(compileExcludeMatcher(["a**b**c"])?.("aXXbYYc")).toBe(true);
    expect(compileExcludeMatcher(["a?*b?*c?*d"])?.("a1Xb2Yc3Zd")).toBe(true);
    expect(compileExcludeMatcher(["a*b\\c*d*e*f"])?.("aXb/cYdZeWf")).toBe(true);
    expect(() => compileExcludeMatcher(["a*b\\c*d*e*f*g"])).toThrow(/glob pattern too complex/);
    expect(() => compileExcludeMatcher(["a?*b?*c?*d?*e"])).toThrow(/glob pattern too complex/);
  });

  it("clips an over-complex pattern embedded mid-message instead of echoing it whole", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-glob-clip-"));
    try {
      const longPattern = `a*a*a*a*x${"y".repeat(80)}`;
      const res = await handleMcpRequest({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "bla_discover", arguments: { directory: dir, exclude: [longPattern] } },
      });
      const result = res?.result as { isError?: boolean; structuredContent?: { error?: string } };
      expect(result.isError).toBe(true);
      const error = result.structuredContent?.error ?? "";
      expect(error).toContain("glob pattern too complex");
      expect(error).toContain("…");
      expect(error.length).toBeLessThan(400);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reports an over-complex exclude as an MCP tool error without taking down the server", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-glob-cap-"));
    try {
      for (const name of ["bla_discover", "bla_harden", "bla_lint"]) {
        const res = await handleMcpRequest({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name, arguments: { directory: dir, exclude: ["a*a*a*a*x"] } },
        });
        const result = res?.result as { isError?: boolean; structuredContent?: { error?: string } };
        expect(result.isError, name).toBe(true);
        expect(result.structuredContent?.error, name).toMatch(/glob pattern too complex/);
      }
      const alive = await handleMcpRequest({ jsonrpc: "2.0", id: 2, method: "tools/list" });
      expect(alive?.error).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
