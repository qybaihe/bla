import { createHash } from "node:crypto";
import { closeSync, lstatSync, openSync, readSync } from "node:fs";
import { join, resolve } from "node:path";
import {
  readBoundedRegularFile,
  type BoundedRegularFileRead,
} from "../core/bounded-read.js";

/** File name of the project-level summary `hardenProject` writes. */
export const HARDEN_SUMMARY_FILE_NAME = "bla-harden-summary.json";

/** A summary is BLA-authored metadata; refuse to buffer anything larger. */
export const MAX_HARDEN_SUMMARY_BYTES = 8 * 1024 * 1024;

/** Chunk size for hashing artifacts without loading them whole. */
const HASH_CHUNK_BYTES = 1024 * 1024;

/** Current summary schema; v2 adds `runId`. */
export const HARDEN_SUMMARY_SCHEMA = "bla-harden-summary/v2";

export interface SerializedHardenSummary {
  /** Indented JSON when it fits under {@link MAX_HARDEN_SUMMARY_BYTES}; null when it does not. */
  readonly json: string | null;
  /** UTF-8 byte length of the serialized summary (even when refused). */
  readonly bytes: number;
  readonly limit: number;
}

/**
 * Serialize a harden summary for disk while honoring the same byte ceiling the
 * reader enforces ({@link readHardenRunSummary}): a summary BLA writes is never
 * one BLA itself would refuse to read back. Returns `json: null` above the cap
 * so the caller can record an honest failure instead of writing it whole.
 */
export function serializeHardenSummary(payload: unknown): SerializedHardenSummary {
  const json = JSON.stringify(payload, null, 2);
  const bytes = Buffer.byteLength(json, "utf8");
  return {
    json: bytes <= MAX_HARDEN_SUMMARY_BYTES ? json : null,
    bytes,
    limit: MAX_HARDEN_SUMMARY_BYTES,
  };
}

/** Stable inputs that identify one harden run's planned work. */
export interface HardenRunIdentity {
  readonly blaVersion: string;
  readonly directory: string;
  readonly intensity: string;
  readonly weaveDecoys: boolean;
  readonly selfSeal: boolean;
  /** Seed participates only in the one-way run-id hash. */
  readonly seed?: string | number;
  readonly artifacts: readonly {
    readonly relativePath: string;
    readonly format: string;
    readonly outputPath: string;
  }[];
}

/**
 * Deterministic, content-addressed run id: identical inputs and planned outputs
 * always yield the same id, so it can be recomputed and cross-checked later.
 * Unsigned — it proves consistency, not authorship.
 */
export function computeHardenRunId(identity: HardenRunIdentity): string {
  const artifacts = [...identity.artifacts]
    .map((a) => ({
      relativePath: a.relativePath,
      format: a.format,
      outputPath: a.outputPath,
    }))
    .sort((x, y) => (x.relativePath < y.relativePath ? -1 : x.relativePath > y.relativePath ? 1 : 0));
  const canonical = JSON.stringify({
    blaVersion: identity.blaVersion,
    directory: identity.directory,
    intensity: identity.intensity,
    weaveDecoys: identity.weaveDecoys,
    selfSeal: identity.selfSeal,
    ...(identity.seed !== undefined ? { seed: String(identity.seed) } : {}),
    artifacts,
  });
  return `bla-run-${createHash("sha256").update(canonical).digest("hex").slice(0, 24)}`;
}

export interface HardenRunSummary {
  readonly schema: string;
  readonly runId: string;
  readonly [key: string]: unknown;
}

export interface ReadHardenRunSummaryResult {
  readonly summaryPath: string;
  readonly runId: string;
  readonly runIdMatches: boolean | null;
  readonly summary: HardenRunSummary;
}

/**
 * Read back a persisted harden summary (file, or the directory holding it) and
 * optionally assert it belongs to `expectRunId`. Throws on a missing/unreadable
 * file, a non-summary JSON, a pre-v2 summary without `runId`, or an id mismatch,
 * so a bad lookup can never read as a successful correlation.
 */
export function readHardenRunSummary(
  location: string,
  expectRunId?: string,
): ReadHardenRunSummaryResult {
  const abs = resolve(location);
  const locationStat = lstatSync(abs, { throwIfNoEntry: false });
  if (!locationStat) {
    throw new Error(`Run summary not found: ${abs}`);
  }
  // A link is never treated as the directory to read from, and the summary
  // file itself is read through one pinned descriptor with a no-follow open.
  const summaryPath = locationStat.isDirectory() ? join(abs, HARDEN_SUMMARY_FILE_NAME) : abs;
  let read: BoundedRegularFileRead;
  try {
    read = readBoundedRegularFile(summaryPath, MAX_HARDEN_SUMMARY_BYTES);
  } catch (err) {
    throw new Error(
      `Run summary could not be read: ${summaryPath} (${err instanceof Error ? err.message : String(err)})`,
    );
  }
  if (read.kind === "missing") {
    throw new Error(`Run summary not found: ${summaryPath}`);
  }
  if (read.kind === "not-regular") {
    throw new Error(`Run summary is not a regular file: ${summaryPath}`);
  }
  if (read.kind === "too-large") {
    throw new Error(
      `Run summary is ${read.bytes} bytes, above the ${MAX_HARDEN_SUMMARY_BYTES}-byte ceiling; refusing to read it whole: ${summaryPath}`,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(read.bytes.toString("utf8"));
  } catch (err) {
    throw new Error(
      `Run summary is not valid JSON: ${summaryPath} (${err instanceof Error ? err.message : String(err)})`,
    );
  }
  if (
    typeof parsed !== "object" ||
    parsed === null ||
    Array.isArray(parsed) ||
    typeof (parsed as { schema?: unknown }).schema !== "string" ||
    !(parsed as { schema: string }).schema.startsWith("bla-harden-summary/")
  ) {
    throw new Error(`Not a BLA harden summary: ${summaryPath}`);
  }
  const record = parsed as { schema: string; runId?: unknown };
  if (typeof record.runId !== "string" || record.runId.length === 0) {
    throw new Error(
      `Harden summary has no runId (schema ${record.schema}); re-run bla_harden to produce ${HARDEN_SUMMARY_SCHEMA}: ${summaryPath}`,
    );
  }
  const runId = record.runId;
  if (expectRunId !== undefined && expectRunId !== runId) {
    throw new Error(
      `Run id mismatch: expected ${expectRunId} but ${summaryPath} records ${runId}`,
    );
  }
  return {
    summaryPath,
    runId,
    runIdMatches: expectRunId === undefined ? null : true,
    summary: parsed as HardenRunSummary,
  };
}

/** sha256 hex of a file's bytes, streamed in chunks for large artifacts. */
export function sha256File(path: string): string {
  const hash = createHash("sha256");
  const fd = openSync(path, "r");
  try {
    const chunk = Buffer.allocUnsafe(HASH_CHUNK_BYTES);
    let read = 0;
    while ((read = readSync(fd, chunk, 0, chunk.length, null)) > 0) {
      hash.update(chunk.subarray(0, read));
    }
  } finally {
    closeSync(fd);
  }
  return hash.digest("hex");
}

/**
 * Deterministic run id for a single-artifact defend/protect run, bound to the
 * produced output bytes so a later re-hash can confirm the output is unchanged.
 */
export function computeArtifactRunId(input: {
  readonly tool: string;
  readonly inputPath: string;
  readonly outputPath: string;
  readonly outputSha256: string;
}): string {
  const canonical = JSON.stringify({
    tool: input.tool,
    inputPath: resolve(input.inputPath),
    outputPath: resolve(input.outputPath),
    outputSha256: input.outputSha256,
  });
  return `bla-run-${createHash("sha256").update(canonical).digest("hex").slice(0, 24)}`;
}
