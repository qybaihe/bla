import { describe, expect, it } from "vitest";
import { compileExcludeMatcher } from "../src/core/exclude.js";
import { globToRegExp } from "../src/core/sibling-globs.js";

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
});
