import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  MAX_SCAN_CHARS,
  lintJsAesUnwrapFile,
  readJsAesScanPrefix,
} from "../src/engine/js-aes-unwrap-lint.js";

const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratchDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-js-aes-window-"));
  tempDirs.push(dir);
  return dir;
}

function bigFile(chars: number): string {
  const dir = scratchDir();
  const target = join(dir, "bundle.js");
  writeFileSync(target, "a".repeat(chars), "utf8");
  return target;
}

describe("js-aes-unwrap lint reads only its scan window", () => {
  it("never materialises more than the window even for a much larger artifact", () => {
    const target = bigFile(MAX_SCAN_CHARS * 6);
    const text = readJsAesScanPrefix(target);
    expect(text.length).toBeLessThanOrEqual(MAX_SCAN_CHARS * 4 + 4);
    expect(text.length).toBeLessThan(MAX_SCAN_CHARS * 6);
  });

  it("still reports the truncated window for an oversized artifact", () => {
    const target = bigFile(MAX_SCAN_CHARS * 2);
    const report = lintJsAesUnwrapFile(target);
    expect(report.truncated).toBe(true);
    expect(report.oneLineAdvice).toContain("truncated");
  });

  it("handles multi-byte UTF-8 straddling the byte limit without hiding truncation", () => {
    const dir = scratchDir();
    const target = join(dir, "utf8-bundle.js");
    // Three-byte BMP characters: the byte cap lands mid-code-point, and the
    // decoded character count still exceeds MAX_SCAN_CHARS.
    writeFileSync(target, "界".repeat(MAX_SCAN_CHARS + 100), "utf8");
    const report = lintJsAesUnwrapFile(target);
    expect(report.truncated).toBe(true);

    const fits = join(dir, "fits.js");
    writeFileSync(fits, "é".repeat(1000), "utf8");
    expect(lintJsAesUnwrapFile(fits).truncated).toBeUndefined();
  });

  it("refuses a directory instead of reading it", () => {
    const dir = scratchDir();
    const sub = join(dir, "nested");
    mkdirSync(sub);
    expect(() => lintJsAesUnwrapFile(sub)).toThrow(/not a regular file/);
  });
});
