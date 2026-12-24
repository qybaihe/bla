import { describe, expect, it } from "vitest";
import { digestTableRows } from "../src/shields/formats/sqlite.js";
import { minimizeSqliteDatabaseBuffer } from "../src/shields/formats/sqlite.js";

/**
 * Regression tests for A-22/A-23:
 * - A-22: digestTableRows must limit rows to prevent OOM from materialising
 *   all rows via statement.all() fallback on older node:sqlite.
 * - A-23: minimizeSqliteDatabaseBuffer must handle ALTER TABLE DROP COLUMN
 *   errors gracefully.
 */
describe("sqlite OOM fallback and DROP COLUMN guard (A-22/A-23)", () => {
  it("digestTableRows limits rows to prevent OOM", () => {
    const rows: Iterable<unknown> = (function* () {
      for (let i = 0; i < 100000; i++) {
        yield { id: i, name: `row_${i}` };
      }
    })();

    const result = digestTableRows(rows);
    // Should cap rows at MAX_DIGEST_ROWS to prevent OOM
    expect(result.rowCount).toBeLessThanOrEqual(50000);
    expect(typeof result.sha256).toBe("string");
    expect(result.sha256.length).toBe(64);
  });

  it("minimizeSqliteDatabaseBuffer handles DROP COLUMN on missing column", () => {
    const { DatabaseSync } = require("node:sqlite");
    const { mkdtempSync, rmSync, writeFileSync, readFileSync } = require("node:fs");
    const { join } = require("node:path");
    const { tmpdir } = require("node:os");

    const tempDir = mkdtempSync(join(tmpdir(), "bla-sqlite-dropcol-"));
    const dbPath = join(tempDir, "test.sqlite");
    const db = new DatabaseSync(dbPath);
    try {
      db.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)");
      db.exec("INSERT INTO t (name) VALUES ('a')");
      db.close();

      const bytes = readFileSync(dbPath);
      let result: Buffer | null = null;
      let error: Error | null = null;
      try {
        result = minimizeSqliteDatabaseBuffer(bytes, [
          { table: "t", column: "nonexistent_column" },
        ]);
      } catch (e) {
        error = e as Error;
      }
      if (error) {
        expect(error.message).toContain("DROP COLUMN");
      }
      if (result) {
        expect(result).toBeInstanceOf(Buffer);
      }
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
