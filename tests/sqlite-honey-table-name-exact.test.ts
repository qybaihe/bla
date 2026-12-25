import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { getDatabaseSyncClass, isNodeSqliteAvailable } from "../src/core/sqlite-runtime.js";
import {
  evaluateSqliteSensitivityPolicy,
  inspectSqliteBuffer,
  type SqliteSensitivityPolicy,
} from "../src/shields/formats/sqlite.js";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function dbWithCustomerEnclaveTable(): Buffer {
  const dir = mkdtempSync(join(tmpdir(), "bla-sqlite-enclave-name-"));
  dirs.push(dir);
  const path = join(dir, "app.sqlite");
  const DatabaseSync = getDatabaseSyncClass();
  const db = new DatabaseSync(path);
  try {
    db.exec(
      `CREATE TABLE user_enclave_state (id INTEGER PRIMARY KEY, offline_token TEXT NOT NULL);
       INSERT INTO user_enclave_state (id, offline_token) VALUES (1, 'tok_live_9988776655');`,
    );
  } finally {
    db.close();
  }
  return readFileSync(path);
}

const POLICY: SqliteSensitivityPolicy = {
  policyId: "customer-enclave-table-policy",
  rules: [
    {
      ruleId: "NO-OFFLINE-TOKEN",
      tablePattern: "user_enclave_state",
      columnPattern: "offline_token",
      classification: "forbidden-in-client-artifact",
      remediation: "Remove offline_token before distributing the database.",
    },
  ],
};

/**
 * `isHoneyTableName` matched any table name containing "enclave_", so an
 * ordinary application table such as `user_enclave_state` was treated as one of
 * BLA's decoy tables: it dropped out of `businessTables`, the sensitive-column
 * policy never looked at it, and the honey count was overstated.
 */
describe.skipIf(!isNodeSqliteAvailable())("SQLite honey table name classification", () => {
  it("keeps a customer table that merely contains 'enclave_' in the business tables", () => {
    const bytes = dbWithCustomerEnclaveTable();
    const inspection = inspectSqliteBuffer(bytes, POLICY);
    expect(inspection.validSqlite).toBe(true);
    expect(inspection.businessTables).toContain("user_enclave_state");
    expect(inspection.honeyTablesCount).toBe(0);
  });

  it("reports an exposed sensitive column inside that customer table", () => {
    const bytes = dbWithCustomerEnclaveTable();
    const report = evaluateSqliteSensitivityPolicy(bytes, POLICY);
    expect(report.confidentialityState).toBe("policy-violation-exposed");
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({
      ruleId: "NO-OFFLINE-TOKEN",
      table: "user_enclave_state",
      column: "offline_token",
      status: "exposed",
    });
  });
});
