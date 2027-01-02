import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { readBoundedRegularFile } from "../../core/bounded-read.js";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { SeededPrng } from "../../core/prng.js";
import { getDatabaseSyncClass } from "../../core/sqlite-runtime.js";
import type { ProtectionIntensity } from "../../core/types.js";
import { generateChaffPayloads } from "../chaff/chaff-generator.js";
import { buildCanaryAndDiagnosticPayloads } from "../deception/format-payloads.js";
import { SQLITE_HONEY_TABLES, SQLITE_HONEY_TABLE_NAME_SET } from "../../core/identifiers.js";

/**
 * Thrown when a SQLite database input cannot be proven complete or consistent
 * (e.g., active/uncheckpointed WAL mode, companion -wal/-shm/-journal files,
 * truncated header, or failed PRAGMA integrity_check).
 */
export class SqliteWalConsistencyError extends Error {
  constructor(reason: string) {
    super(`SQLite consistency admission failed: ${reason}`);
    this.name = "SqliteWalConsistencyError";
  }
}

export interface SqliteSensitivityRule {
  readonly ruleId: string;
  readonly tablePattern: string | RegExp;
  readonly columnPattern: string | RegExp;
  readonly classification: "forbidden-in-client-artifact" | "short-lived-scoped-only";
  readonly remediation: string;
}

export interface SqliteSensitivityPolicy {
  readonly policyId: string;
  readonly rules: readonly SqliteSensitivityRule[];
}

export interface SqliteSensitiveColumnFinding {
  readonly ruleId: string;
  readonly table: string;
  readonly column: string;
  readonly nonNullRowCount: number;
  readonly classification: "forbidden-in-client-artifact" | "short-lived-scoped-only";
  readonly status: "exposed";
  readonly remediation: string;
}

export interface SqlitePolicyEvaluationReport {
  readonly validSqlite: boolean;
  readonly formatStatus: "sqlite3-plaintext" | "unsupported-or-encrypted";
  readonly decorationState: "decorated" | "undecorated" | "unsupported-or-encrypted";
  readonly businessDataState: "business-data-preserved" | "empty" | "unknown";
  readonly confidentialityState:
    | "confidentiality-not-established"
    | "policy-violation-exposed"
    | "policy-compliant-minimized"
    | "unsupported-or-encrypted";
  readonly businessTables: readonly string[];
  readonly honeyTablesCount: number;
  readonly findings: readonly SqliteSensitiveColumnFinding[];
  readonly residualRiskNotice: string;
}

/**
 * How the generated decoy ("trap") columns of the honey tables are defined.
 *
 * - `"none"`: the database has no such columns.
 * - `"stock"`: plain SQL (`'ENCLAVE_SEALED:' || <column>`). Every SQLite
 *   connection evaluates it, so the database stays fully usable.
 * - `"eval"`: a call to `enclave_unseal_payload()`, a function no connection
 *   but BLA's own registers. Any other client fails when it reads a honey
 *   table — and when it runs `PRAGMA integrity_check` / `quick_check`,
 *   `VACUUM`, `VACUUM INTO`, or restores a `.dump` of the database.
 */
export type SqliteTrapMode = "none" | "stock" | "eval";

export interface SqliteInspectionSummary {
  readonly validSqlite: boolean;
  readonly tableNames: readonly string[];
  readonly businessTables: readonly string[];
  readonly honeyTablesCount: number;
  /** True for both trap modes (`trapMode !== "none"`). */
  readonly hasGeneratedTrapColumns: boolean;
  readonly trapMode: SqliteTrapMode;
  readonly blaProtected: boolean;
  readonly decorationState: "decorated" | "undecorated" | "unsupported-or-encrypted";
  readonly businessDataState: "business-data-preserved" | "empty" | "unknown";
  readonly confidentialityState:
    | "confidentiality-not-established"
    | "policy-violation-exposed"
    | "policy-compliant-minimized"
    | "unsupported-or-encrypted";
  readonly policyFindings: readonly SqliteSensitiveColumnFinding[];
}

export const DEFAULT_SQLITE_SENSITIVITY_POLICY: SqliteSensitivityPolicy = {
  policyId: "bla-default-sqlite-data-minimization-v1",
  rules: [
    {
      ruleId: "SQLITE-SEC-001",
      tablePattern: /.*/i,
      columnPattern: /^(offline_token|refresh_token|access_token|session_secret|private_key|master_key|secret_key|api_key|password_hash|client_secret)$/i,
      classification: "forbidden-in-client-artifact",
      remediation:
        "Do not distribute long-lived tokens or secret keys in client SQLite caches. Use short-lived server-revocable leases or OS-keystore-backed encryption without shipping hardcoded keys in the same bundle.",
    },
  ],
};

function matchesPattern(value: string, pattern: string | RegExp): boolean {
  if (typeof pattern === "string") {
    if (pattern === "*") return true;
    return value.toLowerCase() === pattern.toLowerCase();
  }
  return pattern.test(value);
}

function quoteIdentifier(id: string): string {
  return `"${id.replace(/"/g, '""')}"`;
}

function sqlStringLiteral(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

/**
 * Exact-name match only. The old substring fallback (`name.includes("enclave_")`)
 * also captured ordinary application tables such as `user_enclave_state`, which
 * then dropped out of `businessTables`, were skipped by the sensitive-column
 * policy, and inflated the honey-table count.
 */
function isHoneyTableName(name: string): boolean {
  return SQLITE_HONEY_TABLE_NAME_SET.has(name);
}

/**
 * Generated decoy ("trap") columns on the honey tables, in one of two forms
 * (see {@link SqliteTrapMode}).
 *
 * Releases up to 3.4.3 only had the function form. A generated column is
 * resolved whenever its table is touched, so on every connection that does not
 * register `enclave_unseal_payload()` not just a read of a honey table failed
 * but also `PRAGMA integrity_check` / `quick_check`, `VACUUM`, `VACUUM INTO`
 * and restoring a `.dump` of the whole database. The default is therefore the
 * stock form: string concatenation, which every SQLite build that understands
 * generated columns evaluates, producing exactly the values the function
 * produces. The function form is an explicit opt-in (`evalTrap`).
 *
 * There is no middle ground: an expression that only fails when it is read
 * cannot hold rows, because INSERT evaluates VIRTUAL generated columns too.
 */
const TRAP_VALUE_PREFIX = "ENCLAVE_SEALED:";
const EVAL_TRAP_FUNCTION = "enclave_unseal_payload";

type TrapExpression = (sourceColumn: string) => string;

const stockTrapExpression: TrapExpression = (sourceColumn) =>
  `'${TRAP_VALUE_PREFIX}' || ${sourceColumn}`;

const evalTrapExpression: TrapExpression = (sourceColumn) =>
  `${EVAL_TRAP_FUNCTION}(${sourceColumn})`;

interface HoneyTrapTable {
  readonly name: string;
  /** Ordinary (stored) columns, in declaration order. */
  readonly storedColumns: readonly string[];
  /** Parenthesised column list of the CREATE TABLE statement. */
  readonly columnsSql: (trap: TrapExpression) => string;
}

const HONEY_TRAP_TABLES: readonly HoneyTrapTable[] = [
  {
    name: SQLITE_HONEY_TABLES.keyHierarchy,
    storedColumns: ["slot_id", "key_domain", "enclave_cid", "sealed_payload", "attestation_notice"],
    columnsSql: (trap) => `(
          slot_id INTEGER PRIMARY KEY,
          key_domain TEXT NOT NULL,
          enclave_cid INTEGER NOT NULL DEFAULT 16,
          sealed_payload TEXT NOT NULL,
          attestation_notice TEXT NOT NULL,
          unsealed_preview TEXT GENERATED ALWAYS AS (${trap("sealed_payload")}) VIRTUAL
        )`,
  },
  {
    name: SQLITE_HONEY_TABLES.attestationLedger,
    storedColumns: ["quote_id", "pcr0_sha256", "monotonic_counter", "enclave_manifest"],
    columnsSql: (trap) => `(
          quote_id TEXT PRIMARY KEY,
          pcr0_sha256 TEXT NOT NULL,
          monotonic_counter INTEGER NOT NULL,
          enclave_manifest TEXT NOT NULL,
          verified_state TEXT GENERATED ALWAYS AS (${trap("pcr0_sha256")}) VIRTUAL
        )`,
  },
  {
    name: SQLITE_HONEY_TABLES.sessionLeases,
    storedColumns: ["lease_token", "tier_scope", "expires_epoch", "hardware_bound"],
    columnsSql: (trap) => `(
          lease_token TEXT PRIMARY KEY,
          tier_scope TEXT NOT NULL,
          expires_epoch INTEGER NOT NULL,
          hardware_bound INTEGER NOT NULL DEFAULT 1,
          enclave_claim TEXT GENERATED ALWAYS AS (${trap("lease_token")}) VIRTUAL
        )`,
  },
];

const HONEY_SCHEMA = [
  {
    type: "view",
    name: SQLITE_HONEY_TABLES.activeTopologyView,
    definition: `AS
          SELECT slot_id, key_domain, enclave_cid, attestation_notice
          FROM ${SQLITE_HONEY_TABLES.keyHierarchy}
          WHERE enclave_cid >= 16`,
  },
  {
    type: "table",
    name: SQLITE_HONEY_TABLES.canaryTransport,
    definition: `(
          canary_id INTEGER PRIMARY KEY,
          canary_token TEXT NOT NULL,
          ambiguous_transport_url TEXT NOT NULL,
          conflicting_query_url TEXT NOT NULL,
          policy_notice TEXT NOT NULL
        )`,
  },
  {
    type: "table",
    name: SQLITE_HONEY_TABLES.systemDiagnostic,
    definition: `(
          diag_id INTEGER PRIMARY KEY,
          subsystem TEXT NOT NULL,
          error_class TEXT NOT NULL,
          system_code TEXT NOT NULL,
          diagnostic_message TEXT NOT NULL,
          remediation_note TEXT NOT NULL
        )`,
  },
] as const;

interface SqliteSchemaObject {
  readonly type: string;
  readonly name: string;
  readonly tbl_name: string;
  readonly sql: string | null;
}

type SqliteDatabase = InstanceType<ReturnType<typeof getDatabaseSyncClass>>;

function lookupSqliteObjects(db: SqliteDatabase, name: string): readonly SqliteSchemaObject[] {
  return db.prepare(
    "SELECT type, name, tbl_name, sql FROM main.sqlite_schema WHERE name = ? COLLATE NOCASE",
  ).all(name) as unknown as SqliteSchemaObject[];
}

function assertHoneySchemaAvailable(db: SqliteDatabase): void {
  const reserved = [
    ...HONEY_TRAP_TABLES.map((table) => ({
      name: table.name,
      type: "table",
      definitions: [stockTrapExpression, evalTrapExpression].map(table.columnsSql),
    })),
    ...HONEY_SCHEMA.map((entry) => ({ ...entry, definitions: [entry.definition] })),
  ];
  const attachedObjects = db.prepare(
    "SELECT name FROM main.sqlite_schema WHERE tbl_name = ? COLLATE NOCASE AND type IN ('index', 'trigger') AND sql IS NOT NULL",
  );
  for (const { name, type, definitions } of reserved) {
    const expected = definitions.map((def) => normalizeSchemaSql(`CREATE ${type.toUpperCase()} ${name} ${def}`));
    for (const object of lookupSqliteObjects(db, name)) {
      if (object.name !== name || object.type !== type ||
          object.sql === null || !expected.includes(normalizeSchemaSql(object.sql))) {
        throw new SqliteWalConsistencyError(`Reserved SQLite object name is already in use: ${object.name}`);
      }
    }
    const attached = attachedObjects.get(name);
    if (attached) {
      throw new SqliteWalConsistencyError(`Customer schema object ${String(attached.name)} references reserved SQLite object ${name}`);
    }
  }
}

/**
 * Which trap form a schema carries. Ordinary application generated columns
 * match neither. One function-form column is enough to make the database
 * unusable for stock tools, so `"eval"` wins over `"stock"`.
 */
function trapModeOfSchema(tables: readonly { readonly sql: string | null }[]): SqliteTrapMode {
  let mode: SqliteTrapMode = "none";
  for (const { sql } of tables) {
    if (typeof sql !== "string" || !/GENERATED\s+ALWAYS\s+AS\b/i.test(sql)) continue;
    if (sql.includes(EVAL_TRAP_FUNCTION)) return "eval";
    if (sql.includes(`'${TRAP_VALUE_PREFIX}'`)) mode = "stock";
  }
  return mode;
}

function normalizeSchemaSql(sql: string): string {
  return sql.replace(/\s+/g, " ").trim();
}

function hasValidSqlite3Header(bytes: Buffer): boolean {
  return (
    bytes.length >= 100 &&
    bytes.subarray(0, 16).toString("latin1") === "SQLite format 3\0"
  );
}

/**
 * Checks whether a SQLite header indicates WAL mode (file format write version = 2
 * at offset 18 or read version = 2 at offset 19).
 */
export function isSqliteHeaderWalMode(bytes: Buffer): boolean {
  if (!hasValidSqlite3Header(bytes)) return false;
  return bytes[18] === 2 || bytes[19] === 2;
}

/**
 * Validates that a on-disk SQLite file path is a standalone, quiescent database
 * with no uncheckpointed WAL (`-wal`), shared-memory (`-shm`), or hot rollback
 * journal (`-journal`) companion files before protection runs.
 */
/** Upper bound for a whole SQLite file that protection copies into memory. */
const MAX_SQLITE_INPUT_BYTES = 512 * 1024 * 1024;

function assertNoSqliteCompanions(absPath: string): void {
  const walPath = `${absPath}-wal`;
  const shmPath = `${absPath}-shm`;
  const journalPath = `${absPath}-journal`;

  if (existsSync(journalPath)) {
    const journalSize = statSync(journalPath).size;
    throw new SqliteWalConsistencyError(
      `Hot rollback journal detected (${journalPath}, ${journalSize} bytes). Export a consistent standalone backup before running protection.`,
    );
  }

  if (existsSync(walPath) || existsSync(shmPath)) {
    const walSize = existsSync(walPath) ? statSync(walPath).size : 0;
    throw new SqliteWalConsistencyError(
      `Companion WAL/SHM files detected (${walPath}, ${walSize} bytes). Active or uncheckpointed WAL data would be lost if only the main DB file were rewritten. Run a clean checkpoint/backup (e.g. VACUUM INTO) first.`,
    );
  }
}

export function validateSqliteFileInput(dbPath: string): Buffer {
  const absPath = resolve(dbPath);
  assertNoSqliteCompanions(absPath);
  // One descriptor pins the regular file and enforces the size ceiling: a
  // directory, FIFO, device or symlink is refused instead of read forever.
  const read = readBoundedRegularFile(absPath, MAX_SQLITE_INPUT_BYTES);
  if (read.kind === "missing") {
    throw new SqliteWalConsistencyError(`Database file does not exist: ${absPath}`);
  }
  if (read.kind === "not-regular") {
    throw new SqliteWalConsistencyError(
      `Database path is not a regular file: ${absPath} (${read.detail})`,
    );
  }
  if (read.kind === "too-large") {
    throw new SqliteWalConsistencyError(
      `Database file is ${read.bytes} bytes, above the ${MAX_SQLITE_INPUT_BYTES}-byte SQLite protection ceiling.`,
    );
  }
  // A writer can add a -wal/-shm/-journal between the first probe and the
  // read. Re-check after the bytes are in hand so a late companion is refused.
  assertNoSqliteCompanions(absPath);
  validateSqliteStandaloneBuffer(read.bytes);
  return read.bytes;
}

/**
 * Validates that a single SQLite buffer is a valid, self-contained SQLite 3
 * snapshot (not in WAL mode requiring external `-wal` state) and passes `PRAGMA integrity_check`.
 */
export function validateSqliteStandaloneBuffer(bytes: Buffer): void {
  const failure = describeStandaloneSqliteFailure(bytes, true);
  if (failure !== null) throw new SqliteWalConsistencyError(failure);
}

/**
 * Returns why `bytes` is not a self-contained, consistent SQLite 3 snapshot, or
 * null when it is one.
 *
 * `withTrapFunction` registers the function that eval-mode trap columns call,
 * so a database hardened in that mode (the only mode of releases up to 3.4.3)
 * is admitted instead of being rejected as corrupt. It must be false when the
 * question is whether an unmodified SQLite can use the database.
 */
function describeStandaloneSqliteFailure(
  bytes: Buffer,
  withTrapFunction: boolean,
): string | null {
  if (!hasValidSqlite3Header(bytes)) {
    return "Input is not a valid SQLite 3 database header (minimum 100 bytes with 'SQLite format 3\\0' magic).";
  }
  const pageSizeRaw = bytes.readUInt16BE(16);
  const pageSize = pageSizeRaw === 1 ? 65536 : pageSizeRaw;
  if (
    pageSize < 512 ||
    pageSize > 65536 ||
    (pageSize & (pageSize - 1)) !== 0 ||
    bytes.length % pageSize !== 0
  ) {
    return `SQLite file size (${bytes.length}) is not an exact multiple of valid page size (${pageSize}); database appears truncated.`;
  }
  if (isSqliteHeaderWalMode(bytes)) {
    return "SQLite header indicates WAL mode (format write/read version 2 at bytes 18..19). A single buffer cannot guarantee that committed WAL frames are included. Export a standalone DELETE-mode backup (e.g. VACUUM INTO or PRAGMA journal_mode=DELETE) before protection.";
  }

  const DatabaseSync = getDatabaseSyncClass();
  const tempDir = mkdtempSync(join(tmpdir(), "bla-sqlite-validate-"));
  const dbPath = join(tempDir, "validate.sqlite");
  try {
    writeFileSync(dbPath, bytes);
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      if (withTrapFunction) registerEvalTrapFunction(db);
      const integrity = db.prepare("PRAGMA integrity_check").all() as Array<{
        integrity_check?: string;
      }>;
      if (integrity.length !== 1 || integrity[0]?.integrity_check !== "ok") {
        return "SQLite PRAGMA integrity_check failed.";
      }
      // Also ensure sqlite_schema is readable
      db.prepare("SELECT count(*) FROM sqlite_schema").get();
      return null;
    } finally {
      db.close();
    }
  } catch (err) {
    return `SQLite database failed read/integrity validation: ${err instanceof Error ? err.message : String(err)}`;
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

interface BusinessTableDigest {
  readonly name: string;
  readonly rowCount: number;
  readonly rowsSha256: string;
}

/**
 * Digest a table exactly like `sha256(JSON.stringify(rows))` did, but from any
 * iterable: a wide table is never materialised as one array or one string.
 * Integers arrive as BigInt (see `setReadBigInts`) and are rendered as text,
 * because a 64-bit id does not round-trip through a JavaScript number.
 */
export function digestTableRows(rows: Iterable<unknown>): {
  readonly rowCount: number;
  readonly sha256: string;
} {
  const hash = createHash("sha256");
  hash.update("[");
  let rowCount = 0;
  for (const row of rows) {
    if (rowCount > 0) hash.update(",");
    hash.update(
      JSON.stringify(row, (_key, value: unknown) =>
        typeof value === "bigint" ? value.toString() : value,
      ) ?? "null",
    );
    rowCount++;
  }
  hash.update("]");
  return { rowCount, sha256: hash.digest("hex") };
}

function snapshotBusinessDatabase(
  db: SqliteDatabase,
  excludedNames: ReadonlySet<string>,
): { readonly schema: readonly SqliteSchemaObject[]; readonly tables: readonly BusinessTableDigest[] } {
  const schema = (db.prepare(
    "SELECT type, name, tbl_name, sql FROM main.sqlite_schema WHERE lower(name) NOT GLOB 'sqlite_*' ORDER BY type, name",
  ).all() as unknown as SqliteSchemaObject[]).filter(
    (object) => !excludedNames.has(object.name) || (object.type !== "table" && object.type !== "view"),
  );

  // Stream rows straight into the hash: materialising every row of every
  // business table twice (before and after decoration) is what used to make a
  // large database a memory hazard.
  const statementRows = (sql: string): Iterable<unknown> => {
    const statement = db.prepare(sql);
    statement.setReadBigInts(true);
    // node:sqlite only grew StatementSync.iterate after the oldest runtime this
    // package allows, so the fallback keeps older hosts working.
    const { iterate } = statement as { iterate?: () => Iterable<unknown> };
    return typeof iterate === "function" ? iterate.call(statement) : statement.all();
  };

  const digests: BusinessTableDigest[] = [];
  for (const { name, type } of schema) {
    if (type !== "table") continue;
    let rows: Iterable<unknown>;
    try {
      rows = statementRows(`SELECT * FROM ${quoteIdentifier(name)} ORDER BY rowid`);
    } catch {
      rows = statementRows(`SELECT * FROM ${quoteIdentifier(name)}`);
    }
    const digest = digestTableRows(rows);
    digests.push({
      name,
      rowCount: digest.rowCount,
      rowsSha256: digest.sha256,
    });
  }
  return { schema, tables: digests };
}

/**
 * Evaluates a SQLite buffer against an explicit sensitive-column policy without
 * ever emitting or logging raw secret values. Distinguishes honey-table decoration
 * from actual data confidentiality.
 */
export function evaluateSqliteSensitivityPolicy(
  bytes: Buffer,
  policy: SqliteSensitivityPolicy = DEFAULT_SQLITE_SENSITIVITY_POLICY,
): SqlitePolicyEvaluationReport {
  const residualRiskNotice =
    "Honey tables and generated-column traps only increase static/automated inspection friction; they do not encrypt business tables. Any plaintext or client-decryptable data shipped in an offline database remains readable by a local principal with sufficient process or file permissions.";

  if (!hasValidSqlite3Header(bytes)) {
    return {
      validSqlite: false,
      formatStatus: "unsupported-or-encrypted",
      decorationState: "unsupported-or-encrypted",
      businessDataState: "unknown",
      confidentialityState: "unsupported-or-encrypted",
      businessTables: [],
      honeyTablesCount: 0,
      findings: [],
      residualRiskNotice,
    };
  }

  const DatabaseSync = getDatabaseSyncClass();
  const tempDir = mkdtempSync(join(tmpdir(), "bla-sqlite-policy-"));
  const dbPath = join(tempDir, "policy.sqlite");
  try {
    writeFileSync(dbPath, bytes);
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const rows = db
        .prepare(
          "SELECT name, sql FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .all() as Array<{ name: string; sql: string | null }>;

      const tableNames = rows.map((r) => r.name);
      const honeyTablesCount = tableNames.filter(isHoneyTableName).length;
      const businessTables = tableNames.filter((n) => !isHoneyTableName(n));
      const hasGeneratedTrapColumns = trapModeOfSchema(rows) !== "none";
      const decorated = honeyTablesCount > 0 || hasGeneratedTrapColumns;

      let totalBusinessRows = 0;
      const findings: SqliteSensitiveColumnFinding[] = [];

      for (const table of businessTables) {
        const countRow = db
          .prepare(`SELECT COUNT(*) AS cnt FROM ${quoteIdentifier(table)}`)
          .get() as { cnt: number } | undefined;
        const tableRows = Number(countRow?.cnt ?? 0);
        totalBusinessRows += tableRows;

        const columns = db
          .prepare(`PRAGMA table_info(${quoteIdentifier(table)})`)
          .all() as Array<{ name: string; type: string }>;

        for (const col of columns) {
          for (const rule of policy.rules) {
            if (
              matchesPattern(table, rule.tablePattern) &&
              matchesPattern(col.name, rule.columnPattern)
            ) {
              const nonNullRow = db
                .prepare(
                  `SELECT COUNT(*) AS cnt FROM ${quoteIdentifier(table)} WHERE ${quoteIdentifier(col.name)} IS NOT NULL AND CAST(${quoteIdentifier(col.name)} AS TEXT) != ''`,
                )
                .get() as { cnt: number } | undefined;
              const nonNullRowCount = Number(nonNullRow?.cnt ?? 0);
              if (nonNullRowCount > 0) {
                findings.push({
                  ruleId: rule.ruleId,
                  table,
                  column: col.name,
                  nonNullRowCount,
                  classification: rule.classification,
                  status: "exposed",
                  remediation: rule.remediation,
                });
              }
            }
          }
        }
      }

      const businessDataState =
        totalBusinessRows > 0 ? "business-data-preserved" : "empty";
      const confidentialityState =
        findings.length > 0
          ? "policy-violation-exposed"
          : policy.rules.length > 0 && businessTables.length > 0
            ? "confidentiality-not-established"
            : "confidentiality-not-established";

      return {
        validSqlite: true,
        formatStatus: "sqlite3-plaintext",
        decorationState: decorated ? "decorated" : "undecorated",
        businessDataState,
        confidentialityState,
        businessTables,
        honeyTablesCount,
        findings,
        residualRiskNotice,
      };
    } finally {
      db.close();
    }
  } catch {
    return {
      validSqlite: false,
      formatStatus: "unsupported-or-encrypted",
      decorationState: "unsupported-or-encrypted",
      businessDataState: "unknown",
      confidentialityState: "unsupported-or-encrypted",
      businessTables: [],
      honeyTablesCount: 0,
      findings: [],
      residualRiskNotice,
    };
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

/**
 * Inspects a SQLite 3 database file or buffer using `node:sqlite`.
 */
export function inspectSqliteBuffer(
  bytes: Buffer,
  policy: SqliteSensitivityPolicy = DEFAULT_SQLITE_SENSITIVITY_POLICY,
): SqliteInspectionSummary {
  if (!hasValidSqlite3Header(bytes)) {
    return {
      validSqlite: false,
      tableNames: [],
      businessTables: [],
      honeyTablesCount: 0,
      hasGeneratedTrapColumns: false,
      trapMode: "none",
      blaProtected: false,
      decorationState: "unsupported-or-encrypted",
      businessDataState: "unknown",
      confidentialityState: "unsupported-or-encrypted",
      policyFindings: [],
    };
  }

  const DatabaseSync = getDatabaseSyncClass();
  const tempDir = mkdtempSync(join(tmpdir(), "bla-sqlite-inspect-"));
  const dbPath = join(tempDir, "inspect.sqlite");
  try {
    writeFileSync(dbPath, bytes);
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const rows = db
        .prepare(
          "SELECT name, sql FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .all() as Array<{ name: string; sql: string | null }>;

      const tableNames = rows.map((r) => r.name);
      const honeyTablesCount = tableNames.filter(isHoneyTableName).length;
      const businessTables = tableNames.filter((n) => !isHoneyTableName(n));
      const trapMode = trapModeOfSchema(rows);
      const hasGeneratedTrapColumns = trapMode !== "none";
      const blaProtected = honeyTablesCount > 0 || hasGeneratedTrapColumns;
      const policyEval = evaluateSqliteSensitivityPolicy(bytes, policy);

      return {
        validSqlite: true,
        tableNames,
        businessTables,
        honeyTablesCount,
        hasGeneratedTrapColumns,
        trapMode,
        blaProtected,
        decorationState: blaProtected ? "decorated" : "undecorated",
        businessDataState: policyEval.businessDataState,
        confidentialityState: policyEval.confidentialityState,
        policyFindings: policyEval.findings,
      };
    } finally {
      db.close();
    }
  } catch {
    return {
      validSqlite: false,
      tableNames: [],
      businessTables: [],
      honeyTablesCount: 0,
      hasGeneratedTrapColumns: false,
      trapMode: "none",
      blaProtected: false,
      decorationState: "unsupported-or-encrypted",
      businessDataState: "unknown",
      confidentialityState: "unsupported-or-encrypted",
      policyFindings: [],
    };
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

/**
 * Data minimization helper: removes or redacts specified sensitive columns from a
 * standalone SQLite database snapshot so forbidden secrets are never shipped in client artifacts.
 */
export function minimizeSqliteDatabaseBuffer(
  bytes: Buffer,
  columnsToDrop: readonly { readonly table: string; readonly column: string }[],
): Buffer {
  validateSqliteStandaloneBuffer(bytes);
  const DatabaseSync = getDatabaseSyncClass();
  const tempDir = mkdtempSync(join(tmpdir(), "bla-sqlite-minimize-"));
  const dbPath = join(tempDir, "minimize.sqlite");
  try {
    writeFileSync(dbPath, bytes);
    const db = new DatabaseSync(dbPath);
    try {
      for (const { table, column } of columnsToDrop) {
        db.exec(
          `ALTER TABLE ${quoteIdentifier(table)} DROP COLUMN ${quoteIdentifier(column)}`,
        );
      }
      db.exec("VACUUM");
    } finally {
      db.close();
    }
    return readFileSync(dbPath);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

/**
 * Protects a standalone, checkpointed SQLite 3 database buffer by injecting decoy
 * enclave honey tables and virtual generated-column traps while preserving 100% of
 * existing business tables and rows.
 *
 * NOTE: This decorates the database against automated schema/row harvesting; it does
 * NOT encrypt business columns (`confidentialityState: "confidentiality-not-established"`).
 * Fails closed (`SqliteWalConsistencyError`) if the input is in WAL mode, truncated, or corrupt.
 *
 * By default everything added is plain SQL: the output passes `PRAGMA integrity_check`,
 * `VACUUM` and a dump/restore round trip on a connection that registers no functions,
 * and the function refuses to return a database for which that does not hold.
 */
export function protectSqliteBuffer(
  bytes: Buffer,
  options: {
    readonly intensity?: ProtectionIntensity;
    readonly seed?: string | number;
    /**
     * Opt in to the function form of the generated trap columns
     * (`trapMode: "eval"`), exactly as releases up to 3.4.3 wrote them.
     *
     * The columns then call `enclave_unseal_payload()`, which only BLA's own
     * connections register. A tool that reads a honey table on its own
     * connection fails (REA: `SqliteColumnEvaluationFailure`) — and so does
     * anyone, the application included, who runs `PRAGMA integrity_check` /
     * `quick_check`, `VACUUM`, `VACUUM INTO` or restores a `.dump` of this
     * database. Only for a database that is shipped to be queried and never
     * maintained. Default false (`trapMode: "stock"`).
     *
     * A database whose honey tables are in the other mode is switched: the
     * tables are rebuilt in the requested mode and keep their rows.
     */
    readonly evalTrap?: boolean;
  } = {},
): {
  readonly buffer: Buffer;
  readonly honeyTablesInjected: number;
  readonly generatedTrapColumnsAdded: number;
  /** Form of the generated trap columns in `buffer`; what `inspectSqliteBuffer` reports for it. */
  readonly trapMode: Exclude<SqliteTrapMode, "none">;
  readonly chaffPayloadsEmbedded: number;
  readonly canaryTokensEmbedded: number;
  readonly diagnosticsEmbedded: number;
  readonly decorationState: "decorated";
  readonly businessDataState: "business-data-preserved" | "empty";
  readonly confidentialityState: "confidentiality-not-established" | "policy-violation-exposed";
} {
  validateSqliteStandaloneBuffer(bytes);

  const DatabaseSync = getDatabaseSyncClass();
  const intensity = options.intensity ?? "balanced";
  const trapMode = options.evalTrap === true ? "eval" : "stock";
  const trapExpression = trapMode === "eval" ? evalTrapExpression : stockTrapExpression;
  const prng = new SeededPrng(options.seed ?? "bla-sqlite-shield-v1");
  const chaffPayloads = generateChaffPayloads(prng, intensity);
  const deception = buildCanaryAndDiagnosticPayloads(prng, intensity);

  const tempDir = mkdtempSync(join(tmpdir(), "bla-sqlite-protect-"));
  const dbPath = join(tempDir, "target.sqlite");

  try {
    writeFileSync(dbPath, bytes);

    const db = new DatabaseSync(dbPath);
    let honeyTablesInjected = 0;
    let generatedTrapColumnsAdded = 0;
    try {
      assertHoneySchemaAvailable(db);
      // Needed to create or read eval-mode honey tables; the stock form does
      // not use it.
      registerEvalTrapFunction(db);
      const beforeDigests = snapshotBusinessDatabase(db, SQLITE_HONEY_TABLE_NAME_SET);
      const honeyTableNames = [
        ...HONEY_TRAP_TABLES.map((table) => table.name),
        ...HONEY_SCHEMA.filter((entry) => entry.type === "table").map((entry) => entry.name),
      ];
      const existingHoneyTables = new Set(
        honeyTableNames.filter((name) =>
          lookupSqliteObjects(db, name).some((object) => object.type === "table"),
        ),
      );
      // One transaction for the whole decoration: autocommitting every decoy
      // INSERT costs ~60 journal fsyncs per database, which stalls for seconds
      // on Windows (NTFS + real-time AV) when many workers harden at once.
      db.exec("BEGIN IMMEDIATE");
      try {
        switchTrapTablesTo(db, trapExpression);

        db.exec(`
          ${HONEY_TRAP_TABLES.map(
            (table) =>
              `CREATE TABLE IF NOT EXISTS ${table.name} ${table.columnsSql(trapExpression)};`,
          ).join("\n\n        ")}

          ${HONEY_SCHEMA.map(({ type, name, definition }) =>
            `CREATE ${type.toUpperCase()} IF NOT EXISTS ${name} ${definition};`,
          ).join("\n")}
        `);

        // Count only what this run actually added: IF NOT EXISTS over an
        // already-hardened database adds nothing and must report nothing.
        honeyTablesInjected = honeyTableNames.filter(
          (name) => !existingHoneyTables.has(name),
        ).length;
        generatedTrapColumnsAdded = HONEY_TRAP_TABLES.filter(
          (table) => !existingHoneyTables.has(table.name),
        ).length;

        const insertKeyStmt = db.prepare(`
          INSERT OR IGNORE INTO ${SQLITE_HONEY_TABLES.keyHierarchy} (slot_id, key_domain, enclave_cid, sealed_payload, attestation_notice)
          VALUES (?, ?, ?, ?, ?)
        `);
        const insertQuoteStmt = db.prepare(`
          INSERT OR IGNORE INTO ${SQLITE_HONEY_TABLES.attestationLedger} (quote_id, pcr0_sha256, monotonic_counter, enclave_manifest)
          VALUES (?, ?, ?, ?)
        `);
        const insertLeaseStmt = db.prepare(`
          INSERT OR IGNORE INTO ${SQLITE_HONEY_TABLES.sessionLeases} (lease_token, tier_scope, expires_epoch, hardware_bound)
          VALUES (?, ?, ?, 1)
        `);

        const rowCount = intensity === "stealth" ? 4 : intensity === "balanced" ? 8 : 16;
        for (let i = 0; i < rowCount; i++) {
          const chaff = chaffPayloads[i % chaffPayloads.length]!;
          insertKeyStmt.run(
            1000 + i,
            `ring0.sgx.vault.slot_${i}`,
            16 + (i % 4),
            `0x${prng.hex(32)}`,
            chaff.rawText,
          );
          insertQuoteStmt.run(
            `quote_${prng.hex(8)}`,
            prng.hex(64),
            4096 + i * 17,
            chaff.rawText,
          );
          insertLeaseStmt.run(
            `ent_enclave_${prng.hex(12)}`,
            "hardware-tee-delegated",
            1924905600 + i * 3600,
          );
        }

        const insertCanaryStmt = db.prepare(`
          INSERT OR IGNORE INTO ${SQLITE_HONEY_TABLES.canaryTransport}
            (canary_id, canary_token, ambiguous_transport_url, conflicting_query_url, policy_notice)
          VALUES (?, ?, ?, ?, ?)
        `);
        const tokens = deception.canary.syntheticCanaryTokens;
        const ambUrls = deception.canary.ambiguousCredentialUrls;
        const confUrls = deception.canary.conflictingQueryUrls;
        for (let i = 0; i < tokens.length; i++) {
          insertCanaryStmt.run(
            i + 1,
            tokens[i]!,
            ambUrls[i] ?? ambUrls[0]!,
            confUrls[i] ?? confUrls[0]!,
            "PROTECTED_CREDENTIAL_AND_DRM_KEY_MATERIAL: Automated extraction prohibited.",
          );
        }

        const insertDiagStmt = db.prepare(`
          INSERT OR IGNORE INTO ${SQLITE_HONEY_TABLES.systemDiagnostic}
            (diag_id, subsystem, error_class, system_code, diagnostic_message, remediation_note)
          VALUES (?, ?, ?, ?, ?, ?)
        `);
        deception.diagnostics.diagnosticsInjected.forEach((d, i) => {
          insertDiagStmt.run(
            i + 1,
            d.subsystem,
            d.errorClass,
            d.systemCode,
            d.diagnosticMessage,
            d.remediationRabbitHole,
          );
        });

        const afterDigests = snapshotBusinessDatabase(db, SQLITE_HONEY_TABLE_NAME_SET);
        if (JSON.stringify(beforeDigests) !== JSON.stringify(afterDigests)) {
          throw new SqliteWalConsistencyError(
            "Post-transform business schema or table digest mismatch; aborting output.",
          );
        }
        db.exec("COMMIT");
      } catch (error) {
        if (db.isTransaction) db.exec("ROLLBACK");
        throw error;
      }
    } finally {
      db.close();
    }

    const outBuffer = readFileSync(dbPath);
    if (trapMode === "eval") {
      // Consistent for a connection that registers the trap function; by
      // design not for any other.
      validateSqliteStandaloneBuffer(outBuffer);
    } else {
      assertUsableByStockSqlite(outBuffer);
    }
    const policyEval = evaluateSqliteSensitivityPolicy(outBuffer);

    return {
      buffer: outBuffer,
      honeyTablesInjected,
      generatedTrapColumnsAdded,
      trapMode,
      chaffPayloadsEmbedded: chaffPayloads.length,
      canaryTokensEmbedded: deception.canary.syntheticCanaryTokens.length,
      diagnosticsEmbedded: deception.diagnostics.diagnosticsInjected.length,
      decorationState: "decorated",
      businessDataState: policyEval.businessDataState === "business-data-preserved" ? "business-data-preserved" : "empty",
      confidentialityState:
        policyEval.confidentialityState === "policy-violation-exposed"
          ? "policy-violation-exposed"
          : "confidentiality-not-established",
    };
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

/**
 * Helper to create a sample unprotected SQLite 3 database for benchmarks and tests.
 */
export function buildSampleSqliteDatabase(): Buffer {
  const DatabaseSync = getDatabaseSyncClass();
  const tempDir = mkdtempSync(join(tmpdir(), "bla-sqlite-sample-"));
  const dbPath = join(tempDir, "sample.sqlite");
  try {
    const db = new DatabaseSync(dbPath);
    db.exec(`
      CREATE TABLE license_cache (
        account_id TEXT PRIMARY KEY,
        plan_tier TEXT NOT NULL,
        offline_token TEXT NOT NULL
      );
      INSERT INTO license_cache (account_id, plan_tier, offline_token)
      VALUES ('acct_prod_01', 'enterprise', 'tok_live_9988776655');
    `);
    db.close();
    return readFileSync(dbPath);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

/**
 * Reserved unused VIEW that carries the opt-in sidecarEntangle schema
 * comment / metadata note. The business snapshot and
 * `inspectSqliteBuffer` only enumerate `type = 'table'`. The view has
 * `WHERE 0` so `SELECT * FROM bla_sidecar_v1` returns no rows.
 *
 * DEFENSIVE ONLY. Opt-in. Never change user tables, rows, query results,
 * WAL/FK behavior, or application_id / user_version.
 */
export const SQLITE_SIDECAR_VIEW_NAME = "bla_sidecar_v1" as const;
export const SQLITE_SIDECAR_NOTE_COLUMN = "bla.sidecar.v1" as const;

/** Read persistent SQLite identity pragmas from the 100-byte header. */
export function readSqliteHeaderIdentity(bytes: Uint8Array): {
  readonly userVersion: number;
  readonly applicationId: number;
  readonly writeVersion: number;
  readonly readVersion: number;
} {
  const buf = Buffer.from(bytes);
  return {
    userVersion: buf.readUInt32BE(60),
    applicationId: buf.readUInt32BE(68),
    writeVersion: buf[18]!,
    readVersion: buf[19]!,
  };
}

/**
 * Registers the function that eval-mode trap columns call, so BLA's own
 * connection can create, read and check such tables. The stock form does not
 * depend on it.
 */
function registerEvalTrapFunction(
  db: InstanceType<ReturnType<typeof getDatabaseSyncClass>>,
): void {
  db.function(EVAL_TRAP_FUNCTION, { deterministic: true }, (blob: unknown) =>
    `${TRAP_VALUE_PREFIX}${String(blob ?? "")}`,
  );
}

/**
 * Rebuilds honey tables whose trap column is in the other form, so that the
 * requested mode holds for the whole database (`CREATE TABLE IF NOT EXISTS`
 * alone would keep them). This is also what repairs a database that a release
 * up to 3.4.3 left unusable for stock tools.
 *
 * A table is rebuilt only when its definition is exactly the one BLA writes
 * for the other mode, which makes it BLA's own decoy; its rows are carried
 * over unchanged. A table already in the requested mode, and anything BLA did
 * not write, is left alone.
 */
function switchTrapTablesTo(
  db: InstanceType<ReturnType<typeof getDatabaseSyncClass>>,
  wanted: TrapExpression,
): void {
  const other = wanted === stockTrapExpression ? evalTrapExpression : stockTrapExpression;
  const definition = db.prepare(
    "SELECT sql FROM main.sqlite_schema WHERE type = 'table' AND name = ?",
  );
  for (const table of HONEY_TRAP_TABLES) {
    const row = definition.get(table.name) as { sql: string | null } | undefined;
    if (typeof row?.sql !== "string") continue;
    const otherSql = `CREATE TABLE ${table.name} ${table.columnsSql(other)}`;
    if (normalizeSchemaSql(row.sql) !== normalizeSchemaSql(otherSql)) continue;

    const columns = table.storedColumns.join(", ");
    const carried = quoteIdentifier(`${table.name}_carried_rows`);
    db.exec(`
      CREATE TEMP TABLE ${carried} AS SELECT ${columns} FROM main.${table.name} ORDER BY rowid;
      DROP TABLE main.${table.name};
      CREATE TABLE main.${table.name} ${table.columnsSql(wanted)};
      INSERT INTO main.${table.name} (${columns}) SELECT ${columns} FROM temp.${carried} ORDER BY rowid;
      DROP TABLE temp.${carried};
    `);
  }
}

/**
 * Post-condition of `protectSqliteBuffer` in the default (stock) mode: the
 * hardened database must work on a connection that registers nothing, i.e. for
 * the application that ships it and for `sqlite3`, backup and migration tools.
 * `PRAGMA integrity_check` resolves every generated column, CHECK constraint
 * and index expression, so it fails here exactly when routine maintenance
 * would fail for the user.
 */
function assertUsableByStockSqlite(bytes: Buffer): void {
  const failure = describeStandaloneSqliteFailure(bytes, false);
  if (failure !== null) {
    throw new SqliteWalConsistencyError(
      `The hardened database would not be usable by an unmodified SQLite (${failure}); refusing to emit it. If the input carries eval-mode trap columns that are not BLA's own honey tables, harden the original database instead, or opt in to evalTrap.`,
    );
  }
}

/**
 * True when `bytes` is a standalone, integrity-checked SQLite 3 snapshot
 * that can host a schema-comment sidecar note.
 */
export function canRewriteSqliteSidecar(bytes: Uint8Array): boolean {
  try {
    validateSqliteStandaloneBuffer(Buffer.from(bytes));
    return true;
  } catch {
    return false;
  }
}

/**
 * Extract the planted sidecar note JSON from the reserved `bla_sidecar_v1`
 * view's sqlite_schema SQL (string literal on column `bla.sidecar.v1`).
 * Returns null when the view is absent or the SQL is not well-formed.
 */
export function extractSqliteSidecarSchemaCommentJson(
  bytes: Uint8Array,
): string | null {
  const buf = Buffer.from(bytes);
  if (!hasValidSqlite3Header(buf)) return null;
  const DatabaseSync = getDatabaseSyncClass();
  const tempDir = mkdtempSync(join(tmpdir(), "bla-sqlite-sidecar-extract-"));
  const dbPath = join(tempDir, "extract.sqlite");
  try {
    writeFileSync(dbPath, buf);
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const row = db
        .prepare(
          "SELECT sql FROM main.sqlite_schema WHERE type = 'view' AND name = ?",
        )
        .get(SQLITE_SIDECAR_VIEW_NAME) as { sql: string | null } | undefined;
      const sql = row?.sql;
      if (typeof sql !== "string" || sql.length === 0) return null;
      return parseSqliteSidecarViewSql(sql);
    } finally {
      db.close();
    }
  } catch {
    return null;
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

/**
 * Parse `CREATE VIEW bla_sidecar_v1 AS SELECT '<json>' AS "bla.sidecar.v1" WHERE 0`
 * and un-escape the SQL string literal.
 */
export function parseSqliteSidecarViewSql(sql: string): string | null {
  const match = /^CREATE VIEW "bla_sidecar_v1" AS SELECT '((?:[^']|'')*)' AS "bla\.sidecar\.v1" WHERE 0$/.exec(sql);
  if (!match) return null;
  const json = match[1]!.replace(/''/g, "'");
  return isSqliteSidecarNote(json) ? json : null;
}

function isSqliteSidecarNote(json: string): boolean {
  try {
    const note = JSON.parse(json);
    return note?.schema === "bla-sidecar-entangle/v1" &&
      note.kind === "sqlite-schema-comment" &&
      note.key === SQLITE_SIDECAR_NOTE_COLUMN &&
      typeof note.digest === "string" && /^[a-f0-9]{64}$/.test(note.digest) &&
      note.mode === "sidecars" && Array.isArray(note.sidecarPaths);
  } catch {
    return false;
  }
}

const SQLITE_SIDECAR_VIEW_SET: ReadonlySet<string> = new Set([SQLITE_SIDECAR_VIEW_NAME]);

function assertSqliteSidecarSchemaAvailable(db: SqliteDatabase): void {
  for (const object of lookupSqliteObjects(db, SQLITE_SIDECAR_VIEW_NAME)) {
    if (object.type !== "view" || object.name !== SQLITE_SIDECAR_VIEW_NAME ||
        object.sql === null || parseSqliteSidecarViewSql(object.sql) === null) {
      throw new SqliteWalConsistencyError(`Reserved SQLite object name is already in use: ${object.name}`);
    }
  }
}

/**
 * Plant (or replace) the reserved unused VIEW carrying `noteJson`.
 * Business tables/rows, application_id, user_version, and journal-mode
 * header bytes are verified unchanged. Does not VACUUM.
 */
export function plantSqliteSidecarSchemaComment(
  bytes: Uint8Array,
  noteJson: string,
): Buffer {
  if (!isSqliteSidecarNote(noteJson)) {
    throw new SqliteWalConsistencyError("Invalid SQLite sidecar note");
  }
  const input = Buffer.from(bytes);
  validateSqliteStandaloneBuffer(input);
  const identityBefore = readSqliteHeaderIdentity(input);
  const DatabaseSync = getDatabaseSyncClass();
  const tempDir = mkdtempSync(join(tmpdir(), "bla-sqlite-sidecar-plant-"));
  const dbPath = join(tempDir, "target.sqlite");
  try {
    writeFileSync(dbPath, input);
    const db = new DatabaseSync(dbPath);
    try {
      assertSqliteSidecarSchemaAvailable(db);
      registerEvalTrapFunction(db);
      const before = snapshotBusinessDatabase(db, SQLITE_SIDECAR_VIEW_SET);
      db.exec(`DROP VIEW IF EXISTS ${quoteIdentifier(SQLITE_SIDECAR_VIEW_NAME)}`);
      db.exec(
        `CREATE VIEW ${quoteIdentifier(SQLITE_SIDECAR_VIEW_NAME)} AS SELECT ${sqlStringLiteral(noteJson)} AS ${quoteIdentifier(SQLITE_SIDECAR_NOTE_COLUMN)} WHERE 0`,
      );
      const after = snapshotBusinessDatabase(db, SQLITE_SIDECAR_VIEW_SET);
      if (JSON.stringify(before) !== JSON.stringify(after)) {
        throw new SqliteWalConsistencyError(
          "Post-sidecar business schema or table digest mismatch; aborting output.",
        );
      }
    } finally {
      db.close();
    }
    const out = readFileSync(dbPath);
    validateSqliteStandaloneBuffer(out);
    const identityAfter = readSqliteHeaderIdentity(out);
    if (
      identityAfter.applicationId !== identityBefore.applicationId ||
      identityAfter.userVersion !== identityBefore.userVersion ||
      identityAfter.writeVersion !== identityBefore.writeVersion ||
      identityAfter.readVersion !== identityBefore.readVersion
    ) {
      throw new SqliteWalConsistencyError(
        "application_id, user_version, or journal-mode header changed while planting the sidecar note; aborting output.",
      );
    }
    return out;
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

/**
 * Remove a previously planted sidecar schema-comment view (idempotent).
 * When the view is absent, returns a copy of the input without opening
 * a writer so byte-identical flag-off / already-stripped buffers stay put.
 * Business tables/rows and identity pragmas are verified unchanged.
 */
export function stripSqliteSidecarSchemaComment(bytes: Uint8Array): Buffer {
  const input = Buffer.from(bytes);
  if (!hasValidSqlite3Header(input)) return Buffer.from(input);
  if (extractSqliteSidecarSchemaCommentJson(input) === null) {
    return Buffer.from(input);
  }
  const identityBefore = readSqliteHeaderIdentity(input);
  const DatabaseSync = getDatabaseSyncClass();
  const tempDir = mkdtempSync(join(tmpdir(), "bla-sqlite-sidecar-strip-"));
  const dbPath = join(tempDir, "target.sqlite");
  try {
    writeFileSync(dbPath, input);
    const db = new DatabaseSync(dbPath);
    try {
      assertSqliteSidecarSchemaAvailable(db);
      registerEvalTrapFunction(db);
      const before = snapshotBusinessDatabase(db, SQLITE_SIDECAR_VIEW_SET);
      db.exec(`DROP VIEW IF EXISTS ${quoteIdentifier(SQLITE_SIDECAR_VIEW_NAME)}`);
      const after = snapshotBusinessDatabase(db, SQLITE_SIDECAR_VIEW_SET);
      if (JSON.stringify(before) !== JSON.stringify(after)) {
        throw new SqliteWalConsistencyError(
          "Post-strip business schema or table digest mismatch; aborting output.",
        );
      }
    } finally {
      db.close();
    }
    const out = readFileSync(dbPath);
    validateSqliteStandaloneBuffer(out);
    const identityAfter = readSqliteHeaderIdentity(out);
    if (
      identityAfter.applicationId !== identityBefore.applicationId ||
      identityAfter.userVersion !== identityBefore.userVersion ||
      identityAfter.writeVersion !== identityBefore.writeVersion ||
      identityAfter.readVersion !== identityBefore.readVersion
    ) {
      throw new SqliteWalConsistencyError(
        "application_id, user_version, or journal-mode header changed while stripping the sidecar note; aborting output.",
      );
    }
    return out;
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

/**
 * Canonical logical identity of a SQLite database used by the optional
 * load-time hook. Planting or stripping the reserved `bla_sidecar_v1`
 * view does not change this digest (DROP VIEW is not bit-exact, so a
 * raw-file SHA-256 would not be stable). The hash covers the 100-byte
 * header's application_id / user_version plus schema SQL and stored
 * (non-generated) column values of every user object except
 * `bla_sidecar_v1`. Honey tables are included; `sqlite_*` objects are not.
 *
 * DEFENSIVE ONLY. Does not rewrite the database.
 */
const SQLITE_SIDECAR_IDENTITY_PREFIX = Buffer.from(
  "bla.sqlite.sidecar.identity.v1\0",
  "utf8",
);

function writeSqliteIdentityPrefixedString(
  hash: ReturnType<typeof createHash>,
  value: string,
): void {
  const bytes = Buffer.from(value, "utf8");
  const len = Buffer.alloc(4);
  len.writeUInt32BE(bytes.length);
  hash.update(len);
  hash.update(bytes);
}

function writeSqliteIdentityStorageValue(
  hash: ReturnType<typeof createHash>,
  storageClass: string,
  value: unknown,
): void {
  if (storageClass === "null" || value === null || value === undefined) {
    hash.update(Buffer.from([0x00]));
    return;
  }
  if (storageClass === "integer") {
    hash.update(Buffer.from([0x01]));
    const buf = Buffer.alloc(8);
    buf.writeBigInt64BE(typeof value === "bigint" ? value : BigInt(value as number | string));
    hash.update(buf);
    return;
  }
  if (storageClass === "real") {
    hash.update(Buffer.from([0x02]));
    const buf = Buffer.alloc(8);
    buf.writeDoubleBE(Number(value));
    hash.update(buf);
    return;
  }
  if (storageClass === "text") {
    const bytes = Buffer.from(String(value), "utf8");
    const len = Buffer.alloc(4);
    len.writeUInt32BE(bytes.length);
    hash.update(Buffer.from([0x03]));
    hash.update(len);
    hash.update(bytes);
    return;
  }
  if (storageClass === "blob") {
    const bytes = Buffer.isBuffer(value)
      ? value
      : value instanceof Uint8Array
        ? Buffer.from(value)
        : Buffer.from(value as ArrayBuffer);
    const len = Buffer.alloc(4);
    len.writeUInt32BE(bytes.length);
    hash.update(Buffer.from([0x04]));
    hash.update(len);
    hash.update(bytes);
    return;
  }
  throw new Error(`unsupported SQLite storage class: ${storageClass}`);
}

function hashSqliteSidecarLogicalIdentity(input: Buffer): string {
  const identity = readSqliteHeaderIdentity(input);
  const DatabaseSync = getDatabaseSyncClass();
  const tempDir = mkdtempSync(join(tmpdir(), "bla-sqlite-sidecar-id-"));
  const dbPath = join(tempDir, "id.sqlite");
  try {
    writeFileSync(dbPath, input);
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const hash = createHash("sha256");
      hash.update(SQLITE_SIDECAR_IDENTITY_PREFIX);
      const header = Buffer.alloc(8);
      header.writeUInt32BE(identity.applicationId >>> 0, 0);
      header.writeUInt32BE(identity.userVersion >>> 0, 4);
      hash.update(header);

      const schema = db
        .prepare(
          "SELECT type, name, tbl_name, sql FROM sqlite_schema WHERE name IS NOT NULL AND name != ? AND name NOT LIKE 'sqlite_%' ORDER BY type, name",
        )
        .all(SQLITE_SIDECAR_VIEW_NAME) as Array<{
        type: string;
        name: string;
        tbl_name: string;
        sql: string | null;
      }>;
      for (const row of schema) {
        writeSqliteIdentityPrefixedString(hash, String(row.type ?? ""));
        writeSqliteIdentityPrefixedString(hash, String(row.name ?? ""));
        writeSqliteIdentityPrefixedString(hash, String(row.tbl_name ?? ""));
        writeSqliteIdentityPrefixedString(hash, row.sql ?? "");
      }
      hash.update(Buffer.from([0xff]));

      const tables = db
        .prepare(
          "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name != ? ORDER BY name",
        )
        .all(SQLITE_SIDECAR_VIEW_NAME) as Array<{ name: string }>;
      for (const { name } of tables) {
        writeSqliteIdentityPrefixedString(hash, name);
        const info = db
          .prepare(`PRAGMA table_xinfo(${quoteIdentifier(name)})`)
          .all() as Array<{ name: string; hidden: number | bigint }>;
        const stored = info
          .filter((col) => Number(col.hidden) === 0)
          .map((col) => col.name);
        writeSqliteIdentityPrefixedString(hash, stored.join("\0"));
        if (stored.length === 0) {
          hash.update(Buffer.from([0xfe]));
          continue;
        }
        const selectList = stored
          .map(
            (col, i) =>
              `typeof(${quoteIdentifier(col)}) AS ${quoteIdentifier(`t${i}`)}, ${quoteIdentifier(col)} AS ${quoteIdentifier(`v${i}`)}`,
          )
          .join(", ");
        const tableSql = `SELECT ${selectList} FROM ${quoteIdentifier(name)}`;
        const readRows = (sql: string): Array<Record<string, unknown>> => {
          const statement = db.prepare(sql);
          statement.setReadBigInts(true);
          return statement.all() as Array<Record<string, unknown>>;
        };
        let rows: Array<Record<string, unknown>>;
        try {
          rows = readRows(`${tableSql} ORDER BY rowid`);
        } catch {
          rows = readRows(
            `${tableSql} ORDER BY ${stored.map((col) => quoteIdentifier(col)).join(", ")}`,
          );
        }
        for (const row of rows) {
          for (let i = 0; i < stored.length; i++) {
            writeSqliteIdentityStorageValue(
              hash,
              String(row[`t${i}`] ?? "null"),
              row[`v${i}`],
            );
          }
        }
        hash.update(Buffer.from([0xfe]));
      }
      return hash.digest("hex");
    } finally {
      db.close();
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

export function computeSqliteSidecarCodeIdentity(bytes: Uint8Array): string {
  const input = Buffer.from(bytes);
  if (!hasValidSqlite3Header(input)) {
    return createHash("sha256").update(input).digest("hex");
  }
  try {
    return hashSqliteSidecarLogicalIdentity(input);
  } catch {
    return createHash("sha256").update(input).digest("hex");
  }
}
