import { describe, expect, it } from "vitest";
import { buildSampleSqliteDatabase, minimizeSqliteDatabaseBuffer } from "../src/shields/formats/sqlite.js";

// SF-21 (sqlite part): dropping columns + VACUUM is destructive by design.
// Without an explicit acknowledgement the helper must refuse, so a caller
// cannot lose data by accident. With it, minimization proceeds.
describe("sqlite minimize destructive guard", () => {
  it("refuses to drop columns without explicit acknowledgement", () => {
    const db = buildSampleSqliteDatabase();
    expect(() =>
      minimizeSqliteDatabaseBuffer(db, [{ table: "license_cache", column: "offline_token" }]),
    ).toThrow(/acknowledge|destructive/i);
  });

  it("minimizes when the caller acknowledges destruction", () => {
    const db = buildSampleSqliteDatabase();
    const out = minimizeSqliteDatabaseBuffer(
      db,
      [{ table: "license_cache", column: "offline_token" }],
      { acknowledgeDestructive: true },
    );
    expect(out.length).toBeGreaterThan(0);
    expect(out.subarray(0, 16).toString("latin1")).toBe("SQLite format 3\0");
  });
});
