import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { sanitizeTerminalText, stringifySanitizedJson } from "../src/core/terminal-text.js";

/**
 * `JSON.stringify` escapes C0 but leaves C1 (`U+0080`-`U+009F`) intact, so a crafted
 * file name can still reach a terminal through `--json` output. The read-only package
 * already escapes non-ASCII in its own JSON; the main CLI must do the same.
 */
describe("stringifySanitizedJson keeps machine-readable output terminal-safe", () => {
  it("escapes C1 control characters instead of printing them raw", () => {
    const serialized = stringifySanitizedJson({ path: "evil\u009b[31mred", name: "\u009d\u009b" });
    expect(serialized).toBeDefined();
    expect(serialized).not.toMatch(/[\u0080-\u009f]/);
    expect(serialized).toContain("\\u009b");
    expect(serialized).toContain("\\u009d");
  });

  it("stays valid JSON and round-trips the original value", () => {
    const value = { targetPath: "C:\\répo\\𝓊nicode\\file\u009b.plist", count: 3, nested: { s: "ü" } };
    const serialized = stringifySanitizedJson(value, null, 2);
    expect(serialized).toBeDefined();
    expect(JSON.parse(serialized!)).toEqual(value);
  });

  it("leaves plain ASCII untouched and matches the human-readable rule", () => {
    const value = { a: "plain", b: "/tmp/ok.bin" };
    expect(stringifySanitizedJson(value)).toBe(JSON.stringify(value));
    // The text formatter and the JSON formatter must agree on what is unsafe.
    for (const ch of ["\u009b", "\u009d", "\u202e", "\u200b"]) {
      expect(sanitizeTerminalText(ch)).not.toBe(ch);
      expect(stringifySanitizedJson({ ch })).not.toContain(ch);
    }
  });
});

describe("the CLI emits JSON only through the sanitizing helper", () => {
  it("has no raw JSON.stringify emission left in src/cli.ts", () => {
    const source = readFileSync(resolve(process.cwd(), "src/cli.ts"), "utf8");
    expect(source).not.toContain("JSON.stringify(");
    expect(source).toContain("stringifySanitizedJson(");
  });
});
