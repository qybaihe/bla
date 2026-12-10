import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { discoverAndLintIntegrityCoverage } from "../src/engine/integrity-coverage.js";

/**
 * A directory the discoverer cannot list used to be skipped silently and treated
 * as empty, so an incomplete scan read as a clean one. The optional
 * `onUnreadableDirectory` callback names the hole; it is opt-in, so existing
 * callers keep returning the same report array.
 */

const scratch = mkdtempSync(join(tmpdir(), "bla-ic-unreadable-"));
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

describe("integrity-coverage unreadable-directory reporting", () => {
  it("reports a path it cannot list through the optional callback", () => {
    const file = join(scratch, "not-a-directory.json");
    writeFileSync(file, "{}", "utf8");

    const unreadable: string[] = [];
    const reports = discoverAndLintIntegrityCoverage(file, {
      onUnreadableDirectory: (path) => unreadable.push(path),
    });

    expect(reports).toHaveLength(0);
    expect(unreadable).toHaveLength(1);
    expect(unreadable[0]).toBe(file);
  });

  it("reports nothing for a readable empty tree", () => {
    const unreadable: string[] = [];
    const reports = discoverAndLintIntegrityCoverage(scratch, {
      onUnreadableDirectory: (path) => unreadable.push(path),
    });
    expect(Array.isArray(reports)).toBe(true);
    expect(unreadable).toHaveLength(0);
  });
});
