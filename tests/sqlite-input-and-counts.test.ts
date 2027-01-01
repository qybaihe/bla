import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { isNodeSqliteAvailable } from "../src/core/sqlite-runtime.js";
import {
  buildSampleSqliteDatabase,
  protectSqliteBuffer,
  SqliteWalConsistencyError,
  validateSqliteFileInput,
} from "../src/shields/formats/sqlite.js";

const dirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-sqlite-input-"));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("SQLite input validation and honey report counts", () => {
  it("rejects a non-regular database path with a consistency error", () => {
    const dir = tempDir();
    const fakeDb = join(dir, "fake.sqlite");
    mkdirSync(fakeDb);

    expect(() => validateSqliteFileInput(fakeDb)).toThrow(SqliteWalConsistencyError);
    expect(() => validateSqliteFileInput(fakeDb)).toThrow(/regular file/);
  });

  it.skipIf(!isNodeSqliteAvailable())(
    "reports zero added honey tables and trap columns when they already exist",
    () => {
      const raw = buildSampleSqliteDatabase();
      const first = protectSqliteBuffer(raw, { seed: "idempotent-counts" });
      expect(first.honeyTablesInjected).toBe(5);
      expect(first.generatedTrapColumnsAdded).toBe(3);

      const second = protectSqliteBuffer(first.buffer, { seed: "idempotent-counts" });
      expect(second.honeyTablesInjected).toBe(0);
      expect(second.generatedTrapColumnsAdded).toBe(0);
    },
  );
});
