import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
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

function bigFile(chars: number): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-js-aes-window-"));
  tempDirs.push(dir);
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
});