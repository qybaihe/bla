import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  HARDEN_SUMMARY_FILE_NAME,
  HARDEN_SUMMARY_SCHEMA,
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

// File symlinks need a privilege on Windows; directory junctions do not.
const canSymlinkFile = (() => {
  try {
    const dir = tempDir("bla-run-symlink-probe-");
    const target = join(dir, "a");
    writeFileSync(target, "a");
    symlinkSync(target, join(dir, "b"));
    return true;
  } catch {
    return false;
  }
})();
const canLinkDirectory = (() => {
  try {
    const dir = tempDir("bla-run-junction-probe-");
    const target = join(dir, "target");
    mkdirSync(target);
    symlinkSync(target, join(dir, "link"), process.platform === "win32" ? "junction" : "dir");
    return true;
  } catch {
    return false;
  }
})();

describe("run evidence bounded reads", () => {
  it("refuses a run summary above the byte ceiling", () => {
    const path = join(tempDir("bla-run-summary-"), "bla-harden-summary.json");
    writeFileSync(path, "");
    truncateSync(path, MAX_HARDEN_SUMMARY_BYTES + 1);
    expect(() => readHardenRunSummary(path)).toThrow(/ceiling|too large/i);
  });

  it.skipIf(!canSymlinkFile)("refuses a symlinked run summary instead of reading through it", () => {
    const dir = tempDir("bla-run-summary-symlink-");
    const real = join(dir, "real.json");
    writeFileSync(
      real,
      JSON.stringify({
        schema: HARDEN_SUMMARY_SCHEMA,
        runId: "bla-run-aaaaaaaaaaaaaaaaaaaaaaaa",
        artifacts: [],
      }),
      "utf8",
    );
    const link = join(dir, "link.json");
    symlinkSync(real, link);
    expect(() => readHardenRunSummary(link)).toThrow(/not a regular file/i);
  });

  it.skipIf(!canLinkDirectory)("refuses a run summary reached through a linked directory", () => {
    const dir = tempDir("bla-run-summary-linked-dir-");
    const real = join(dir, "real");
    mkdirSync(real);
    writeFileSync(
      join(real, HARDEN_SUMMARY_FILE_NAME),
      JSON.stringify({
        schema: HARDEN_SUMMARY_SCHEMA,
        runId: "bla-run-aaaaaaaaaaaaaaaaaaaaaaaa",
        artifacts: [],
      }),
      "utf8",
    );
    const link = join(dir, "linked");
    symlinkSync(real, link, process.platform === "win32" ? "junction" : "dir");
    expect(() => readHardenRunSummary(link)).toThrow(/not a regular file|link/i);
  });

  it("hashes large artifacts in chunks with the same digest", () => {
    const path = join(tempDir("bla-run-hash-"), "artifact.bin");
    const bytes = Buffer.alloc(3 * 1024 * 1024 + 7, 0x5a);
    writeFileSync(path, bytes);
    expect(sha256File(path)).toBe(createHash("sha256").update(bytes).digest("hex"));
  });
});