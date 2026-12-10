import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { walkBounded } from "../src/core/walk.js";

/**
 * A walk that stops at `maxFiles` returned a partial list that a caller could
 * not tell apart from a complete one. The new `onTruncated` callback names the
 * cutoff (the depth cutoff already reports through `onError`). It is opt-in, so
 * no existing caller changes behaviour.
 */

const scratch = mkdtempSync(join(tmpdir(), "bla-walk-trunc-"));
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

function dirWithFiles(name: string, count: number): string {
  const dir = join(scratch, name);
  mkdirSync(dir, { recursive: true });
  for (let i = 0; i < count; i++) writeFileSync(join(dir, `f${i}.js`), "");
  return dir;
}

describe("walkBounded file-cap truncation callback", () => {
  it("does not report truncation when every file fits", () => {
    let truncated = 0;
    const files = walkBounded(dirWithFiles("fits", 3), {
      maxDepth: 2,
      maxFiles: 10,
      onTruncated: () => {
        truncated += 1;
      },
    });
    expect(files).toHaveLength(3);
    expect(truncated).toBe(0);
  });

  it("reports the file cap exactly once when it stops early", () => {
    let truncated = 0;
    const files = walkBounded(dirWithFiles("over", 10), {
      maxDepth: 2,
      maxFiles: 4,
      onTruncated: () => {
        truncated += 1;
      },
    });
    expect(files).toHaveLength(4);
    expect(truncated).toBe(1);
  });
});
