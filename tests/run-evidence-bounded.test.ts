import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  MAX_HARDEN_SUMMARY_BYTES,
  readHardenRunSummary,
  sha256File,
} from "../src/engine/run-evidence.js";

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("run evidence bounded reads", () => {
  it("refuses a run summary above the byte ceiling", () => {
    const path = join(tempDir("bla-run-summary-"), "bla-harden-summary.json");
    writeFileSync(path, "");
    truncateSync(path, MAX_HARDEN_SUMMARY_BYTES + 1);
    expect(() => readHardenRunSummary(path)).toThrow(/ceiling|too large/i);
  });

  it("hashes large artifacts in chunks with the same digest", () => {
    const path = join(tempDir("bla-run-hash-"), "artifact.bin");
    const bytes = Buffer.alloc(3 * 1024 * 1024 + 7, 0x5a);
    writeFileSync(path, bytes);
    expect(sha256File(path)).toBe(createHash("sha256").update(bytes).digest("hex"));
  });
});