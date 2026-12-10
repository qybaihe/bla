import { describe, expect, it } from "vitest";

import { blaRollupPlugin } from "../src/bundler/index.js";

/**
 * The skip warning interpolates a build-tool file name and a transform error
 * straight into `console.warn`. Every other terminal-bound path in the repo runs
 * artifact-derived text through `sanitizeTerminalText`, because a crafted file
 * name can carry ESC/OSC or invisible marks that rewrite or hide the operator's
 * line.
 */
describe("bundler skip warning sanitization", () => {
  it("strips control and invisible characters from the warned file name", () => {
    const plugin = blaRollupPlugin({ seed: "sanitize" });
    const warnings: string[] = [];
    const origWarn = console.warn;
    console.warn = (...args: unknown[]) => {
      warnings.push(args.map(String).join(" "));
    };
    try {
      plugin.renderChunk(
        "function ( {", // Unparseable: the transform throws.
        { fileName: "broken\u001b[31m\u200b.js" },
        { format: "es" },
      );
    } finally {
      console.warn = origWarn;
    }

    expect(warnings).toHaveLength(1);
    const warning = warnings[0]!;
    // The visible name is still there, without the escape or zero-width mark.
    expect(warning).toContain("broken?[31m?.js");
    expect(warning).not.toContain("\u001b");
    expect(warning).not.toContain("\u200b");
  });

  it("keeps the warning readable for an ordinary file name", () => {
    const plugin = blaRollupPlugin({ seed: "sanitize-plain" });
    const warnings: string[] = [];
    const origWarn = console.warn;
    console.warn = (...args: unknown[]) => {
      warnings.push(args.map(String).join(" "));
    };
    try {
      plugin.renderChunk("function ( {", { fileName: "chunk-abc.js" }, { format: "es" });
    } finally {
      console.warn = origWarn;
    }
    expect(warnings[0]).toContain("[bla-shield] skipped protection for chunk-abc.js");
  });

  it("sanitizes file names in the build-end skip summary too", () => {
    const plugin = blaRollupPlugin({ seed: "sanitize-summary" });
    const warnings: string[] = [];
    const origWarn = console.warn;
    console.warn = (...args: unknown[]) => {
      warnings.push(args.map(String).join(" "));
    };
    try {
      const output = { format: "es" };
      plugin.renderChunk("function ( {", { fileName: "broken\u001b[31m\u200b.js" }, output);
      plugin.generateBundle.call({ emitFile: () => "map" }, output, {});
    } finally {
      console.warn = origWarn;
    }
    const summary = warnings.find((w) => w.includes("UNPROTECTED"));
    expect(summary).toBeDefined();
    expect(summary).toContain("broken?[31m?.js");
    expect(summary).not.toContain("\u001b");
    expect(summary).not.toContain("\u200b");
  });
});