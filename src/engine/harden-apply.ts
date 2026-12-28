/**
 * The last mile of `bla harden`: getting hardened bytes into the tree that
 * actually ships.
 *
 * `hardenProject` writes a *partial mirror* (`.bla-hardened/`) holding only the
 * hardened artifacts. Until someone copies those over the build output, the
 * project still ships the unprotected originals — and the mirror cannot be run
 * on its own, because every file BLA did not touch (JSON, CSS, assets) is
 * missing from it. `apply` performs that promotion safely:
 *
 * - **Build output only.** A file is promoted only when it lives inside a
 *   build-output directory. Source files are never overwritten: hardened code
 *   is unreadable, and replacing `src/` with it destroys the project.
 * - **Originals are kept — outside the project.** Each overwritten file is
 *   backed up first so `restore` can undo the promotion. The backups live in a
 *   per-user state directory, never under the project: a `.originals/` folder
 *   beside `dist/` would be swept into an npm tarball or an Electron `.asar` and
 *   ship the unprotected code next to the protected one.
 * - **Re-runs are idempotent.** The state records the hash of every promoted
 *   file. A later run recognises build output that is still the hardened bytes
 *   and re-hardens from the saved originals instead of hardening twice; a file
 *   that changed since (the project was rebuilt) is simply a new original.
 */

import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  constants,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { physicalPath } from "../core/output-path.js";
import { resolveBlaStateRoot } from "../core/output-registry.js";
import { readPackageRuntimeEntries } from "../core/dev-tooling.js";
import { sanitizeTerminalText } from "../core/terminal-text.js";
import type { HardenSmokeReport, SmokeCommandResult } from "../core/types.js";
import {
  isMissingPath,
  lstatUnlinkedPath,
  realpathOnDisk,
  writeRawFileAtomicSync,
} from "./protector.js";
import { sha256File } from "./run-evidence.js";

export const HARDEN_APPLY_STATE_SCHEMA = "bla-apply-state/v1" as const;
const STATE_FILE_NAME = "apply-state.json";
const ORIGINALS_DIR_NAME = "originals";
const APPLY_LOCK_NAME = "transaction.lock";

/** One promoted file: what it was, and what it became. */
export interface HardenApplyFileState {
  /** Project-relative POSIX path of the promoted file. */
  readonly relativePath: string;
  /** SHA-256 of the hardened bytes written in place. */
  readonly hardenedSha256: string;
  /** SHA-256 of the file that was there before; `null` when apply created it. */
  readonly originalSha256: string | null;
}

export interface HardenApplyState {
  readonly schema: typeof HARDEN_APPLY_STATE_SCHEMA;
  readonly projectDirectory: string;
  readonly runId: string;
  readonly appliedAtIso: string;
  readonly backupGeneration?: string;
  readonly files: readonly HardenApplyFileState[];
}

export type HardenApplyStatus =
  | "applied"
  /** Dry run: `applied` lists what a real run would overwrite. */
  | "planned"
  | "refused"
  | "failed"
  | "restored"
  | "nothing-to-restore";

export interface HardenApplyReport {
  readonly status: HardenApplyStatus;
  /** Why the promotion was refused or failed. */
  readonly reason?: string;
  /** Project-relative files that now hold hardened bytes. */
  readonly applied?: readonly string[];
  /** Project-relative files apply created (manifests / sidecars beside an artifact). */
  readonly added?: readonly string[];
  /** Project-relative files put back by `restore`. */
  readonly restored?: readonly string[];
  /** Project-relative created files deleted by `restore` or dropped from state by a re-apply. */
  readonly removed?: readonly string[];
  /** Files `restore` left alone because they changed after the promotion. */
  readonly skippedModified?: readonly string[];
  /**
   * `restore` could not put every original back (a file changed after apply), so
   * it kept the backup generation instead of deleting it. The originals of the
   * files listed in `skippedModified` live only there.
   */
  readonly backupsKept?: boolean;
  /**
   * `harden --restore --dry-run`: files the preview could not inspect (not a
   * regular file, or unreadable). The real restore fails on these, so they are
   * never folded into `skippedModified` or left out of the report.
   */
  readonly unreadable?: readonly string[];
  /** Hardened files that are source code, not build output (refusal detail). */
  readonly sourceFiles?: readonly string[];
  /** Where the originals are kept (outside the project). */
  readonly backupDirectory?: string;
}

export interface HardenApplyCandidate {
  /** Absolute path of the hardened file inside the mirror tree. */
  readonly outputPath: string;
  /** Absolute path it replaces inside the project. */
  readonly destinationPath: string;
}

function sha256OfFile(path: string): string {
  requireFile(path);
  // Chunked through the shared helper: `apply` hashes every promoted file twice
  // (mirror output and destination), and a multi-gigabyte build output must not be
  // buffered whole to compute a digest (the same rule applied to the output
  // registry, manifests and release plans).
  return sha256File(path);
}

function toPosix(path: string): string {
  return path.split(sep).join("/");
}

/**
 * Per-project state directory (backups + `apply-state.json`). Keyed on the
 * project's physical path so `/tmp/x` and `/private/tmp/x` share one state.
 * `stateRoot` overrides the per-user root (tests, sandboxes, CI caches).
 */
export function resolveApplyStateDirectory(
  projectDirectory: string,
  stateRoot?: string,
): string {
  const root = resolve(projectDirectory);
  const physical = lstatUnlinkedPath(root) ? realpathOnDisk(root) : physicalPath(root);
  const key = createHash("sha256").update(physical).digest("hex").slice(0, 24);
  return join(resolveBlaStateRoot(stateRoot), "apply", key);
}

function validRelativePath(path: string): boolean {
  return !/[\\:\0]/.test(path) && path.split("/").every((part) => part !== "" && part !== "." && part !== "..");
}

function fileAt(path: string) {
  const stat = lstatUnlinkedPath(path);
  if (stat && !stat.isFile()) throw new Error(`Expected a regular file: ${path}`);
  return stat;
}

function requireFile(path: string) {
  const stat = fileAt(path);
  if (!stat) throw new Error(`File is missing: ${path}`);
  return stat;
}

function destinationExists(path: string): boolean {
  const stat = fileAt(path);
  if (stat && stat.nlink > 1) {
    throw new Error(`Refusing to write through a symlink or hardlinked output: ${path}`);
  }
  return stat !== undefined;
}

function confinedPath(root: string, rel: string): string {
  if (!validRelativePath(rel)) throw new Error(`Path is outside its root: ${rel}`);
  return join(root, rel);
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function loadApplyState(stateDirectory: string): HardenApplyState | undefined {
  const path = join(stateDirectory, STATE_FILE_NAME);
  let bytes: string;
  try {
    if (!destinationExists(path)) return undefined;
    bytes = readFileSync(path, "utf8");
  } catch (error) {
    if (isMissingPath(error)) return undefined;
    throw error;
  }

  try {
    const state = JSON.parse(bytes) as Partial<HardenApplyState> | null;
    const seen = new Set<string>();
    const isDigest = (value: unknown): value is string =>
      typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
    if (
      state === null ||
      state.schema !== HARDEN_APPLY_STATE_SCHEMA ||
      typeof state.projectDirectory !== "string" || !isAbsolute(state.projectDirectory) ||
      typeof state.runId !== "string" || state.runId.length === 0 ||
      typeof state.appliedAtIso !== "string" || !Number.isFinite(Date.parse(state.appliedAtIso)) ||
      (state.backupGeneration !== undefined &&
        (typeof state.backupGeneration !== "string" || !/^[a-f0-9]{32}$/.test(state.backupGeneration))) ||
      !Array.isArray(state.files) ||
      !state.files.every((file) => {
        if (
          file === null || typeof file !== "object" ||
          typeof file.relativePath !== "string" || !validRelativePath(file.relativePath) ||
          !isDigest(file.hardenedSha256) ||
          (file.originalSha256 !== null && !isDigest(file.originalSha256)) ||
          seen.has(file.relativePath)
        ) return false;
        seen.add(file.relativePath);
        return true;
      })
    ) {
      throw new Error("invalid apply-state schema");
    }
    return state as HardenApplyState;
  } catch (error) {
    throw new Error(`Cannot use apply state at ${path}: ${errorMessage(error)}`, { cause: error });
  }
}

function loadProjectApplyState(root: string, stateDirectory: string): HardenApplyState | undefined {
  lstatUnlinkedPath(root);
  lstatUnlinkedPath(stateDirectory);
  const rel = relative(physicalPath(root), physicalPath(resolve(stateDirectory)));
  if (rel === "" || (!isAbsolute(rel) && rel !== ".." && !rel.startsWith(`..${sep}`))) {
    throw new Error("Apply backups must be stored outside the project.");
  }
  const state = loadApplyState(stateDirectory);
  if (state) {
    lstatUnlinkedPath(state.projectDirectory);
    if (physicalPath(root) !== physicalPath(state.projectDirectory)) {
      throw new Error(`Apply state belongs to a different project: ${state.projectDirectory}`);
    }
  }
  return state;
}

function originalsDirectory(stateDirectory: string, generation?: string): string {
  return join(stateDirectory, generation === undefined ? ORIGINALS_DIR_NAME : `originals-${generation}`);
}

function removeTree(path: string): void {
  if (lstatUnlinkedPath(path)) rmSync(path, { recursive: true, force: true });
}

const APPLY_LOCK_OWNER = "owner.json";

interface ApplyLockOwner {
  readonly pid?: number;
  readonly token?: string;
}

function readLockOwner(lockPath: string): ApplyLockOwner | undefined {
  try {
    const owner = JSON.parse(readFileSync(join(lockPath, APPLY_LOCK_OWNER), "utf8")) as {
      pid?: unknown;
      token?: unknown;
    };
    const pid =
      typeof owner.pid === "number" && Number.isInteger(owner.pid) && owner.pid > 0
        ? owner.pid
        : undefined;
    const token =
      typeof owner.token === "string" && owner.token.length > 0 ? owner.token : undefined;
    if (pid === undefined && token === undefined) return undefined;
    return {
      ...(pid !== undefined ? { pid } : {}),
      ...(token !== undefined ? { token } : {}),
    };
  } catch {
    return undefined;
  }
}

function lockOwnerPid(lockPath: string): number | undefined {
  return readLockOwner(lockPath)?.pid;
}

function describeLockOwner(lockPath: string): string {
  const ownerPid = lockOwnerPid(lockPath);
  return ownerPid === undefined
    ? "The lock has no owner record (an older BLA run); check the saved backups before removing it."
    : lockOwnerIsGone(ownerPid)
      ? `The recorded owner process ${ownerPid} has exited; re-run with --clear-stale-lock after checking the saved backups.`
      : `It is owned by live process ${ownerPid}.`;
}

interface ApplyLockIdentity {
  readonly dev: number;
  readonly ino: number;
}

/**
 * Directory identity of the lock this process just published. If an external
 * actor removes or corrupts `owner.json` mid-transaction, the inode still
 * tells our own lock apart from a replacement so release does not strand a
 * lock that `--clear-stale-lock` would then refuse as unowned. Filesystems
 * that report `ino === 0` (some Windows volumes) carry no identity and
 * disable the fallback.
 */
function lockDirectoryIdentity(lockPath: string): ApplyLockIdentity | undefined {
  try {
    const stats = lstatSync(lockPath);
    if (!stats.isDirectory() || stats.ino === 0) return undefined;
    return { dev: stats.dev, ino: stats.ino };
  } catch {
    return undefined;
  }
}

function isSameLockDirectory(lockPath: string, identity: ApplyLockIdentity | undefined): boolean {
  if (identity === undefined) return false;
  const current = lockDirectoryIdentity(lockPath);
  return current !== undefined && current.dev === identity.dev && current.ino === identity.ino;
}

function lockOwnerIsGone(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return false;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ESRCH";
  }
}

function acquireApplyLock(lockPath: string): string {
  // Build the lock directory with its owner record inside a private staging
  // directory, then rename it into place. The visible lock is therefore owned
  // from its first instant; a crash can no longer leave an unowned lock that
  // --clear-stale-lock refuses to recover.
  const token = randomBytes(16).toString("hex");
  const staging = join(
    dirname(lockPath),
    `.${basename(lockPath)}.tmp-${process.pid}-${randomBytes(6).toString("hex")}`,
  );
  mkdirSync(staging, { mode: 0o700 });
  try {
    writeFileSync(
      join(staging, APPLY_LOCK_OWNER),
      JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString(), token }),
      { encoding: "utf8", mode: 0o600 },
    );
    if (existsSync(lockPath)) {
      const exists = new Error(`Lock already exists: ${lockPath}`) as NodeJS.ErrnoException;
      exists.code = "EEXIST";
      throw exists;
    }
    try {
      renameSync(staging, lockPath);
    } catch (error) {
      const err = error as NodeJS.ErrnoException;
      // Windows reports a rename onto an existing directory as EPERM/EACCES;
      // treat it as contention so the caller reads the existing owner record.
      if (err.code !== "EEXIST" && existsSync(lockPath)) err.code = "EEXIST";
      throw err;
    }
  } catch (error) {
    rmSync(staging, { recursive: true, force: true });
    throw error;
  }
  return token;
}

function acquireApplyTransactionGuard(
  stateDirectory: string,
  options: { readonly clearStaleLock?: boolean },
): () => void {
  lstatUnlinkedPath(stateDirectory);
  mkdirSync(stateDirectory, { recursive: true, mode: 0o700 });
  const lockPath = join(stateDirectory, APPLY_LOCK_NAME);
  lstatUnlinkedPath(lockPath);
  let lockToken: string;
  try {
    lockToken = acquireApplyLock(lockPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    const observed = readLockOwner(lockPath);
    const ownerPid = observed?.pid;
    if (
      options.clearStaleLock === true &&
      ownerPid !== undefined &&
      lockOwnerIsGone(ownerPid)
    ) {
      // Quarantine by atomic rename instead of unlink-then-acquire: two
      // clearers racing on the same stale lock can only move it once. Verify
      // the moved record is still the owner we inspected before discarding it;
      // if a fresh owner slipped in between the read and the rename, put its
      // lock back and report contention instead of deleting a live lock.
      const quarantine = join(
        stateDirectory,
        `.${basename(lockPath)}.stale-${process.pid}-${randomBytes(6).toString("hex")}`,
      );
      try {
        renameSync(lockPath, quarantine);
      } catch (renameError) {
        throw new Error(
          `Another apply or restore owns ${lockPath}. The stale lock changed while it was being cleared; retry.`,
          { cause: renameError },
        );
      }
      const moved = readLockOwner(quarantine);
      if (moved?.token !== observed?.token || moved?.pid !== observed?.pid) {
        try {
          if (!existsSync(lockPath)) renameSync(quarantine, lockPath);
        } catch {
          /* leave the quarantined lock for manual recovery */
        }
        throw new Error(
          `Another apply or restore owns ${lockPath}. The lock changed while a stale lock was being cleared; retry.`,
        );
      }
      rmSync(quarantine, { recursive: true, force: true });
      try {
        lockToken = acquireApplyLock(lockPath);
      } catch (acquireError) {
        if ((acquireError as NodeJS.ErrnoException).code !== "EEXIST") throw acquireError;
        throw new Error(
          `Another apply or restore owns ${lockPath}. ${describeLockOwner(lockPath)}`,
          { cause: acquireError },
        );
      }
    } else {
      throw new Error(`Another apply or restore owns ${lockPath}. ${describeLockOwner(lockPath)}`, {
        cause: error,
      });
    }
  }
  const lockIdentity = lockDirectoryIdentity(lockPath);
  return () => {
    // Only the owner that published this lock may remove it; if the lock was
    // replaced while the action ran, leave the new owner's lock intact. A
    // readable token always decides; only when owner.json is missing or
    // unreadable do we fall back to the directory inode captured at acquire,
    // so an externally deleted or corrupted owner record does not strand our
    // own lock as permanently unowned.
    const current = readLockOwner(lockPath);
    if (current?.token !== undefined) {
      if (current.token === lockToken) rmSync(lockPath, { recursive: true, force: true });
      return;
    }
    if (isSameLockDirectory(lockPath, lockIdentity)) {
      rmSync(lockPath, { recursive: true, force: true });
    }
  };
}

/**
 * Serialize apply, suspension and restore across processes sharing this state.
 * `clearStaleLock` removes a lock only when its recorded owner process is gone;
 * a live owner or a lock without an owner record is never cleared.
 */
export function withApplyTransaction<T>(
  stateDirectory: string,
  action: () => T,
  options: { readonly clearStaleLock?: boolean } = {},
): T {
  const release = acquireApplyTransactionGuard(stateDirectory, options);
  try {
    return action();
  } finally {
    release();
  }
}

/**
 * Async counterpart of {@link withApplyTransaction}: holds the same transaction
 * lock until the returned promise settles, so a post-apply smoke gate and any
 * rollback it triggers stay serialized against concurrent apply/restore runs.
 */
export async function withApplyTransactionAsync<T>(
  stateDirectory: string,
  action: () => Promise<T>,
  options: { readonly clearStaleLock?: boolean } = {},
): Promise<T> {
  const release = acquireApplyTransactionGuard(stateDirectory, options);
  try {
    return await action();
  } finally {
    release();
  }
}

function unlinkDestination(path: string): void {
  if (destinationExists(path)) unlinkSync(path);
}

/** Copy a regular file into private backup storage. */
function backupFile(source: string, destination: string): void {
  requireFile(source);
  lstatUnlinkedPath(destination);
  mkdirSync(dirname(destination), { recursive: true });
  copyFileSync(source, destination, constants.COPYFILE_EXCL);
}

function replaceFile(source: string, destination: string): void {
  const { mode } = requireFile(source);
  writeRawFileAtomicSync(destination, readFileSync(source), undefined, { mode: mode & 0o7777 });
}

function requireBackup(path: string, digest: string): void {
  if (!fileAt(path) || sha256OfFile(path) !== digest) {
    throw new Error(`Saved original is missing or damaged: ${path}. Rebuild the project if the backup cannot be recovered.`);
  }
}

/**
 * Project-relative paths that currently hold the hardened bytes of an earlier
 * promotion — i.e. files that must not be fed to the hardener again as-is.
 */
export function listAppliedFiles(
  projectDirectory: string,
  stateDirectory: string,
): readonly string[] {
  const root = resolve(projectDirectory);
  const state = loadProjectApplyState(root, stateDirectory);
  if (state === undefined) return [];
  const applied: string[] = [];
  for (const file of state.files) {
    const abs = confinedPath(root, file.relativePath);
    if (fileAt(abs) && sha256OfFile(abs) === file.hardenedSha256) applied.push(file.relativePath);
  }
  return applied;
}

export interface AppliedOutputSuspension {
  /** True when at least one hardened file was swapped back to its original. */
  readonly active: boolean;
  /** Put the hardened files back (the run did not end in a new promotion). */
  resume(): void;
  /** Drop the parked hardened files (a new promotion replaced them). */
  discard(): void;
}

/**
 * Temporarily swap the hardened files of an earlier promotion back to their
 * originals so a re-harden starts from what the build produced. The hardened
 * bytes are parked in the state directory: `resume()` reinstates them, so a
 * re-harden that fails leaves the project exactly as protected as it was.
 */
export function suspendAppliedOutputs(
  projectDirectory: string,
  stateDirectory: string,
): AppliedOutputSuspension {
  const inactive: AppliedOutputSuspension = { active: false, resume() {}, discard() {} };
  const root = resolve(projectDirectory);
  const state = loadProjectApplyState(root, stateDirectory);
  if (state === undefined) return inactive;
  const originalsDir = originalsDirectory(stateDirectory, state.backupGeneration);
  const suspendedDir = join(stateDirectory, `suspended-${randomBytes(16).toString("hex")}`);
  const parked: HardenApplyFileState[] = [];
  const reinstate = (): void => {
    for (const file of parked) {
      replaceFile(confinedPath(suspendedDir, file.relativePath), confinedPath(root, file.relativePath));
    }
    removeTree(suspendedDir);
  };
  try {
    for (const file of state.files) {
      const abs = confinedPath(root, file.relativePath);
      if (!fileAt(abs) || sha256OfFile(abs) !== file.hardenedSha256) continue;
      destinationExists(abs);
      const backup = confinedPath(originalsDir, file.relativePath);
      if (file.originalSha256 !== null) requireBackup(backup, file.originalSha256);
      backupFile(abs, confinedPath(suspendedDir, file.relativePath));
      if (file.originalSha256 === null) unlinkDestination(abs);
      else replaceFile(backup, abs);
      parked.push(file);
    }
  } catch (error) {
    reinstate();
    throw error;
  }
  if (parked.length === 0) return inactive;
  return {
    active: true,
    resume: reinstate,
    discard: () => removeTree(suspendedDir),
  };
}

/**
 * Undo a promotion: put every original back, delete what apply created, and
 * drop the state. A file whose bytes are no longer the hardened ones (the
 * project was rebuilt, or someone edited it) is left alone and reported.
 */
export function restoreAppliedOriginals(
  projectDirectory: string,
  stateDirectory: string,
  options: {
    readonly clearStaleLock?: boolean;
    /**
     * Set only by the in-process post-apply smoke rollback, which already holds
     * the apply transaction lock across promotion, smoke execution and restore.
     */
    readonly transactionAlreadyHeld?: boolean;
  } = {},
): HardenApplyReport {
  try {
    if (loadProjectApplyState(resolve(projectDirectory), stateDirectory) === undefined) {
      return { status: "nothing-to-restore" };
    }
    if (options.transactionAlreadyHeld === true) {
      return restoreAppliedOriginalsLocked(projectDirectory, stateDirectory);
    }
    return withApplyTransaction(
      stateDirectory,
      () => restoreAppliedOriginalsLocked(projectDirectory, stateDirectory),
      { clearStaleLock: options.clearStaleLock },
    );
  } catch (error) {
    return { status: "failed", reason: `Could not restore applied outputs: ${errorMessage(error)}` };
  }
}

function restoreAppliedOriginalsLocked(
  projectDirectory: string,
  stateDirectory: string,
): HardenApplyReport {
  const root = resolve(projectDirectory);
  let originalsDir: string | undefined;
  const restored: string[] = [];
  const removed: string[] = [];
  const skippedModified: string[] = [];
  try {
    const state = loadProjectApplyState(root, stateDirectory);
    if (state === undefined) return { status: "nothing-to-restore" };
    originalsDir = originalsDirectory(stateDirectory, state.backupGeneration);
    const plan: { file: HardenApplyFileState; destination: string; backup?: string }[] = [];
    for (const file of state.files) {
      const destination = confinedPath(root, file.relativePath);
      if (!fileAt(destination)) {
        if (file.originalSha256 === null) continue;
        const backup = confinedPath(originalsDir, file.relativePath);
        requireBackup(backup, file.originalSha256);
        plan.push({ file, destination, backup });
        continue;
      }
      const current = sha256OfFile(destination);
      if (current === file.originalSha256) continue;
      if (current !== file.hardenedSha256) {
        skippedModified.push(file.relativePath);
        continue;
      }
      destinationExists(destination);
      if (file.originalSha256 === null) {
        plan.push({ file, destination });
      } else {
        const backup = confinedPath(originalsDir, file.relativePath);
        requireBackup(backup, file.originalSha256);
        plan.push({ file, destination, backup });
      }
    }
    for (const step of plan) {
      if (step.backup) {
        replaceFile(step.backup, step.destination);
        restored.push(step.file.relativePath);
      } else {
        unlinkDestination(step.destination);
        removed.push(step.file.relativePath);
      }
    }
    if (skippedModified.length > 0) {
      // Commit only when every file came back. A skipped file's original exists
      // only in this generation, so deleting it here would leave that file
      // permanently unrestorable while the report still said "restored".
      return {
        status: restored.length + removed.length > 0 ? "restored" : "nothing-to-restore",
        restored,
        ...(removed.length > 0 ? { removed } : {}),
        skippedModified,
        backupsKept: true,
        backupDirectory: originalsDir,
        reason:
          `restore left ${skippedModified.length} file(s) alone because they changed after apply; ` +
          `their originals are still in the backup generation`,
      };
    }
    unlinkDestination(join(stateDirectory, STATE_FILE_NAME));
    // The state entry is gone and all restores succeeded. Clean the committed
    // generation without touching a custom staging directory or orphaned backups.
    try {
      removeTree(originalsDir);
    } catch {
      // Restore is committed; an undeletable backup can be reclaimed later.
    }
  } catch (error) {
    return {
      status: "failed",
      reason: `Could not restore applied outputs: ${errorMessage(error)}`,
      restored,
      ...(removed.length > 0 ? { removed } : {}),
      ...(skippedModified.length > 0 ? { skippedModified } : {}),
      ...(originalsDir ? { backupDirectory: originalsDir } : {}),
    };
  }
  return {
    status: restored.length + removed.length > 0 ? "restored" : "nothing-to-restore",
    restored,
    ...(removed.length > 0 ? { removed } : {}),
    ...(skippedModified.length > 0 ? { skippedModified } : {}),
  };
}

export interface HardenApplyBackupAuditReport {
  readonly status: "clean" | "damaged" | "missing";
  readonly projectDirectory: string;
  readonly backupDirectory?: string;
  readonly checked: readonly {
    readonly relativePath: string;
    readonly originalSha256: string | null;
    readonly ok: boolean;
    readonly reason?: string;
  }[];
  readonly issues: readonly string[];
}

/**
 * Read-only check that every backup generation entry still exists and matches
 * the digest recorded by apply. It never acquires the transaction lock, writes
 * files or removes anything, so it is safe to run while diagnosing a stuck
 * apply or lock recovery.
 */
export function auditApplyState(
  projectDirectory: string,
  stateDirectory: string,
): HardenApplyBackupAuditReport {
  const root = resolve(projectDirectory);
  let state: HardenApplyState | undefined;
  try {
    state = loadProjectApplyState(root, stateDirectory);
  } catch (error) {
    return {
      status: "damaged",
      projectDirectory: root,
      checked: [],
      issues: [errorMessage(error)],
    };
  }
  if (state === undefined) {
    return { status: "missing", projectDirectory: root, checked: [], issues: [] };
  }
  const originalsDir = originalsDirectory(stateDirectory, state.backupGeneration);
  const checked: HardenApplyBackupAuditReport["checked"][number][] = [];
  const issues: string[] = [];
  for (const file of state.files) {
    if (file.originalSha256 === null) {
      checked.push({ relativePath: file.relativePath, originalSha256: null, ok: true });
      continue;
    }
    try {
      const backup = confinedPath(originalsDir, file.relativePath);
      requireFile(backup);
      const actual = sha256OfFile(backup);
      if (actual === file.originalSha256) {
        checked.push({ relativePath: file.relativePath, originalSha256: file.originalSha256, ok: true });
      } else {
        const reason = `backup digest mismatch (expected ${file.originalSha256}, got ${actual})`;
        checked.push({
          relativePath: file.relativePath,
          originalSha256: file.originalSha256,
          ok: false,
          reason,
        });
        issues.push(`${file.relativePath}: ${reason}`);
      }
    } catch (error) {
      const reason = errorMessage(error);
      checked.push({
        relativePath: file.relativePath,
        originalSha256: file.originalSha256,
        ok: false,
        reason,
      });
      issues.push(`${file.relativePath}: ${reason}`);
    }
  }
  const hasOriginals = state.files.some((file) => file.originalSha256 !== null);
  return {
    status: issues.length > 0 ? "damaged" : "clean",
    projectDirectory: root,
    ...(hasOriginals ? { backupDirectory: originalsDir } : {}),
    checked,
    issues,
  };
}

/** Preferred build-output directory names, searched first under a project root. */
export const BLA_BUILD_OUTPUT_DIR_NAMES = Object.freeze([
  "dist",
  "build",
  "out",
  "release",
  "Release",
  "Debug",
  "x64",
  "Win32",
  "bin",
  ".next",
  "target",
] as const);

/** True when `relativePath` (POSIX, project-relative) lies in a build-output directory. */
export function isInsideBuildOutput(
  relativePath: string,
  buildDirNames: readonly string[],
  options: {
    readonly buildRoots?: readonly string[];
    /**
     * The harden root is itself the build output (`bla harden dist`). The caller
     * decides this from where the root sits in its project; the directory name
     * alone is not evidence, because a project folder can carry that name too and
     * `apply` must never replace that project's sources.
     */
    readonly rootIsBuildOutput?: boolean;
  } = {},
): boolean {
  if (!validRelativePath(relativePath)) return false;
  const [topLevel, ...rest] = relativePath.split("/");
  // `bin/` holds .NET build output as bin/<Configuration>/<framework>/...; a
  // hand-written launcher directly under bin/ (bin/cli.js) is source, even when
  // the package manifest does not declare it as an entry.
  const isBinLauncher = topLevel === "bin" && rest.length < 2;
  return (rest.length > 0 && buildDirNames.includes(topLevel!) && !isBinLauncher) ||
    options.rootIsBuildOutput === true ||
    (options.buildRoots ?? []).some((root) => relativePath.startsWith(`${root}/`));
}

/**
 * `bin/` is a build-output directory for the generated `<Configuration>/<framework>/…`
 * layout, and also the conventional home of a hand-written launcher. A path the
 * package manifest declares as an entry is source, not build output.
 */
function isDeclaredLauncherPath(
  relativePath: string,
  projectRoot: string,
  declaredEntries: ReadonlySet<string>,
): boolean {
  return relativePath.startsWith("bin/") && declaredEntries.has(resolve(projectRoot, relativePath));
}

/** Map only paths explicitly written by this harden run back into the project. */
export function collectApplyCandidates(params: {
  readonly projectDirectory: string;
  readonly outputRoot: string;
  readonly writtenOutputPaths: readonly string[];
}): HardenApplyCandidate[] {
  const outputRoot = resolve(params.outputRoot);
  const projectRoot = resolve(params.projectDirectory);
  lstatUnlinkedPath(outputRoot);
  lstatUnlinkedPath(projectRoot);
  return [...new Set(params.writtenOutputPaths.map((path) => resolve(path)))].map((outputPath) => {
    const rel = toPosix(relative(outputRoot, outputPath));
    return { outputPath, destinationPath: confinedPath(projectRoot, rel) };
  });
}

/** Promote with private backups and an atomic commit of the new backup index. */
export function applyHardenedOutputs(params: {
  readonly projectDirectory: string;
  readonly stateDirectory: string;
  readonly runId: string;
  readonly candidates: readonly HardenApplyCandidate[];
  readonly buildDirNames: readonly string[];
  readonly buildRoots?: readonly string[];
  /** The harden root is the build output itself; see {@link isInsideBuildOutput}. */
  readonly rootIsBuildOutput?: boolean;
  readonly clearStaleLock?: boolean;
}, transactionAlreadyHeld = false): HardenApplyReport {
  if (!transactionAlreadyHeld) {
    try {
      loadProjectApplyState(resolve(params.projectDirectory), params.stateDirectory);
      return withApplyTransaction(
        params.stateDirectory,
        () => applyHardenedOutputs(params, true),
        { clearStaleLock: params.clearStaleLock },
      );
    } catch (error) {
      return { status: "failed", reason: `Could not start apply: ${errorMessage(error)}` };
    }
  }
  const projectRoot = resolve(params.projectDirectory);
  const relOf = (abs: string): string => toPosix(relative(projectRoot, abs));

  if (params.candidates.length === 0) {
    return { status: "refused", reason: "No hardened files to promote." };
  }
  const declaredEntries = readPackageRuntimeEntries(projectRoot);
  const sourceFiles = params.candidates
    .map((c) => relOf(c.destinationPath))
    .filter(
      (rel) =>
        !isInsideBuildOutput(rel, params.buildDirNames, {
          buildRoots: params.buildRoots,
          rootIsBuildOutput: params.rootIsBuildOutput === true,
        }) ||
        isDeclaredLauncherPath(rel, projectRoot, declaredEntries),
    );
  if (sourceFiles.length > 0) {
    return {
      status: "refused",
      reason: "Apply only promotes files under a recognized build output directory. Build the project first or choose an explicit build output directory.",
      sourceFiles,
    };
  }

  if (new Set(params.candidates.map((candidate) => relOf(candidate.destinationPath))).size !== params.candidates.length) {
    return { status: "refused", reason: "Multiple artifacts target the same apply destination." };
  }

  const generation = randomBytes(16).toString("hex");
  const originalsDir = originalsDirectory(params.stateDirectory, generation);
  const rollbackDir = join(params.stateDirectory, `rollback-${generation}`);
  const entries: HardenApplyFileState[] = [];
  const removed: string[] = [];
  const promoted: { destination: string; rollbackPath?: string }[] = [];
  let previousOriginals: string | undefined;
  try {
    const previous = loadProjectApplyState(projectRoot, params.stateDirectory);
    previousOriginals = previous && originalsDirectory(params.stateDirectory, previous.backupGeneration);
    const previousByPath = new Map((previous?.files ?? []).map((file) => [file.relativePath, file]));
    const plan = params.candidates.map((candidate) => {
      const relativePath = relOf(candidate.destinationPath);
      const destination = confinedPath(projectRoot, relativePath);
      const hardenedSha256 = sha256OfFile(candidate.outputPath);
      const currentSha = destinationExists(destination) ? sha256OfFile(destination) : null;
      const earlier = previousByPath.get(relativePath);
      const reuseOriginal = earlier !== undefined && currentSha === earlier.hardenedSha256;
      const originalSha256 = reuseOriginal ? earlier.originalSha256 : currentSha;
      if (originalSha256 !== null) {
        const original = reuseOriginal ? confinedPath(previousOriginals!, relativePath) : destination;
        if (reuseOriginal) requireBackup(original, originalSha256);
        backupFile(original, confinedPath(originalsDir, relativePath));
      }
      let rollbackPath: string | undefined;
      if (currentSha !== null) {
        rollbackPath = confinedPath(rollbackDir, relativePath);
        backupFile(destination, rollbackPath);
      }
      entries.push({ relativePath, hardenedSha256, originalSha256 });
      previousByPath.delete(relativePath);
      return { candidate, destination, rollbackPath };
    });

    const carried: HardenApplyFileState[] = [];
    for (const file of previousByPath.values()) {
      if (file.originalSha256 === null) {
        const destination = confinedPath(projectRoot, file.relativePath);
        if (fileAt(destination) && sha256OfFile(destination) === file.hardenedSha256) {
          carried.push(file);
        } else {
          removed.push(file.relativePath);
        }
        continue;
      }
      const previousBackup = confinedPath(previousOriginals!, file.relativePath);
      requireBackup(previousBackup, file.originalSha256);
      backupFile(previousBackup, confinedPath(originalsDir, file.relativePath));
      carried.push(file);
    }

    for (const step of plan) {
      replaceFile(step.candidate.outputPath, step.destination);
      promoted.push(step);
    }
    const state: HardenApplyState = {
      schema: HARDEN_APPLY_STATE_SCHEMA,
      projectDirectory: projectRoot,
      runId: params.runId,
      appliedAtIso: new Date().toISOString(),
      backupGeneration: generation,
      files: [...carried, ...entries],
    };
    writeRawFileAtomicSync(join(params.stateDirectory, STATE_FILE_NAME), `${JSON.stringify(state, null, 2)}\n`, "utf8");
  } catch (error) {
    const rollbackFailures: string[] = [];
    for (const step of promoted.reverse()) {
      try {
        if (step.rollbackPath) replaceFile(step.rollbackPath, step.destination);
        else unlinkDestination(step.destination);
      } catch (rollbackError) {
        rollbackFailures.push(errorMessage(rollbackError));
      }
    }
    if (rollbackFailures.length === 0) {
      for (const dir of [originalsDir, rollbackDir]) {
        try { removeTree(dir); } catch { /* leave uncommitted backup data intact */ }
      }
    }
    return {
      status: "failed",
      reason: rollbackFailures.length === 0
        ? `Promotion failed (${errorMessage(error)}); no promotion was committed.`
        : `Promotion failed (${errorMessage(error)}); rollback also failed: ${rollbackFailures.join("; ")}. Pre-promotion copies are in ${rollbackDir}.`,
      ...(previousOriginals !== undefined ? { backupDirectory: previousOriginals } : {}),
    };
  }

  for (const dir of [previousOriginals, rollbackDir]) {
    if (dir === undefined) continue;
    try { removeTree(dir); } catch { /* new state is already committed */ }
  }
  return {
    status: "applied",
    applied: entries.filter((e) => e.originalSha256 !== null).map((e) => e.relativePath),
    ...(entries.some((e) => e.originalSha256 === null)
      ? { added: entries.filter((e) => e.originalSha256 === null).map((e) => e.relativePath) }
      : {}),
    ...(removed.length > 0 ? { removed } : {}),
    backupDirectory: originalsDir,
  };
}

export const DEFAULT_SMOKE_TIMEOUT_MS = 120_000;
export const MAX_SMOKE_TIMEOUT_MS = 3_600_000;
const MAX_SMOKE_COMMAND_CHARS = 16_384;
const MAX_SMOKE_ARGV_ITEMS = 256;
const SMOKE_OUTPUT_TAIL_CHARS = 8_192;
const SMOKE_KILL_GRACE_MS = 250;
const SMOKE_KILL_DRAIN_MS = 2_000;

/**
 * Validate a caller-supplied smoke timeout (milliseconds). Defaults to
 * {@link DEFAULT_SMOKE_TIMEOUT_MS} when omitted.
 */
export function resolveSmokeTimeoutMs(value: number | undefined): number {
  if (value === undefined) return DEFAULT_SMOKE_TIMEOUT_MS;
  if (!Number.isSafeInteger(value) || value < 1 || value > MAX_SMOKE_TIMEOUT_MS) {
    throw new Error(
      `Smoke timeout must be a positive integer up to ${MAX_SMOKE_TIMEOUT_MS} ms (received '${String(value)}').`,
    );
  }
  return value;
}

/**
 * Split a user-supplied smoke command into an argv array without invoking a
 * shell. Supports single quotes, double quotes and backslash escapes so paths
 * with spaces work; performs no variable/command expansion, globbing, pipes,
 * redirection, or `;` / `&&` / `||` chaining — those bytes are passed literally
 * to `argv[0]`.
 */
export function parseSmokeCommand(command: string): string[] {
  if (typeof command !== "string" || command.trim().length === 0) {
    throw new Error("Smoke command must be a non-empty string.");
  }
  if (command.length > MAX_SMOKE_COMMAND_CHARS) {
    throw new Error(
      `Smoke command exceeds the ${MAX_SMOKE_COMMAND_CHARS}-character limit (received ${command.length}).`,
    );
  }
  if (command.includes("\0")) {
    throw new Error("Smoke command must not contain NUL bytes.");
  }

  const argv: string[] = [];
  let current = "";
  let inToken = false;
  let i = 0;

  const pushToken = (): void => {
    argv.push(current);
    if (argv.length > MAX_SMOKE_ARGV_ITEMS) {
      throw new Error(`Smoke command exceeds the ${MAX_SMOKE_ARGV_ITEMS}-argument limit.`);
    }
    current = "";
    inToken = false;
  };

  while (i < command.length) {
    const ch = command[i]!;
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
      if (inToken) pushToken();
      i += 1;
      continue;
    }
    if (ch === "'") {
      const end = command.indexOf("'", i + 1);
      if (end === -1) {
        throw new Error("Unterminated single quote in smoke command.");
      }
      inToken = true;
      current += command.slice(i + 1, end);
      i = end + 1;
      continue;
    }
    if (ch === '"') {
      inToken = true;
      i += 1;
      let closed = false;
      while (i < command.length) {
        const c = command[i]!;
        if (c === '"') {
          closed = true;
          i += 1;
          break;
        }
        if (c === "\\") {
          const next = command[i + 1];
          if (next === undefined) {
            throw new Error("Unterminated escape in double-quoted smoke command.");
          }
          if (next === "\n") {
            i += 2;
            continue;
          }
          if (next === '"' || next === "\\" || next === "$" || next === "`") {
            current += next;
          } else {
            current += `\\${next}`;
          }
          i += 2;
          continue;
        }
        current += c;
        i += 1;
      }
      if (!closed) {
        throw new Error("Unterminated double quote in smoke command.");
      }
      continue;
    }
    if (ch === "\\") {
      const next = command[i + 1];
      if (next === undefined) {
        throw new Error("Trailing backslash in smoke command.");
      }
      if (next === "\n") {
        i += 2;
        continue;
      }
      inToken = true;
      current += next;
      i += 2;
      continue;
    }
    inToken = true;
    current += ch;
    i += 1;
  }
  if (inToken) pushToken();

  if (argv.length === 0 || argv[0]!.length === 0) {
    throw new Error("Smoke command must name an executable.");
  }
  return argv;
}

const SENSITIVE_SMOKE_ENV_NAME =
  /(?:^|_)(?:TOKEN|SECRET\w*|PASSWORD|PASSWD|PASSPHRASE|APIKEY|ACCESSKEY|PRIVATEKEY|KEY|CREDENTIALS?|AUTH|AUTHORIZATION|SESSION|COOKIE|JWT|BEARER)(?:_|$)/i;
/**
 * `SSH_AUTH_SOCK` and friends hold an agent socket path, not a credential;
 * withholding them breaks `git` / `ssh` inside an otherwise ordinary smoke run.
 */
const SMOKE_ENV_NAME_EXEMPT = /_AUTH_SOCK$/i;

/**
 * Environment for the smoke child plus how many inherited variables were
 * withheld. Keeps PATH/SystemRoot and ordinary settings, but never hands the
 * process arbitrary inherited credentials. Only the count is reported — never
 * the withheld names or values.
 */
export function scrubSmokeEnvWithCount(env: NodeJS.ProcessEnv = process.env): {
  readonly env: NodeJS.ProcessEnv;
  readonly scrubbedCount: number;
} {
  const out: NodeJS.ProcessEnv = {};
  let scrubbedCount = 0;
  for (const [name, value] of Object.entries(env)) {
    if (value === undefined) continue;
    if (!SMOKE_ENV_NAME_EXEMPT.test(name) && SENSITIVE_SMOKE_ENV_NAME.test(name)) {
      scrubbedCount += 1;
      continue;
    }
    out[name] = value;
  }
  return { env: out, scrubbedCount };
}

/**
 * Environment for the smoke child: keep PATH/SystemRoot and ordinary settings,
 * but never hand the process arbitrary inherited credentials.
 */
export function scrubSmokeEnv(env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  return scrubSmokeEnvWithCount(env).env;
}

const WINDOWS_DEFAULT_PATHEXT = ".COM;.EXE;.BAT;.CMD";

/**
 * Resolve a bare executable name against `PATH` without letting Windows
 * `CreateProcess` search the child's working directory first — the repository
 * being hardened is `cwd`, so a local `node.exe` would otherwise hijack an
 * allowlisted bare `node`. `PATH` entries that resolve to `cwd` are skipped.
 * Returns `undefined` when `executable` carries a path separator or is absent
 * from `PATH` (the caller then spawns it unchanged so the error is unchanged).
 */
export function resolveBareExecutableOnPath(
  executable: string,
  options: {
    readonly cwd: string;
    readonly pathEnv?: string;
    readonly pathExt?: string;
    readonly platform?: NodeJS.Platform;
  },
): string | undefined {
  if (/[\\/]/.test(executable)) return undefined;
  const platform = options.platform ?? process.platform;
  const delimiter = platform === "win32" ? ";" : ":";
  const rawPath = options.pathEnv ?? process.env.PATH ?? process.env.Path ?? "";
  if (rawPath.length === 0) return undefined;
  const cwdResolved = resolve(options.cwd);
  const isCwd = (dir: string): boolean =>
    platform === "win32" ? dir.toLowerCase() === cwdResolved.toLowerCase() : dir === cwdResolved;
  const candidates =
    platform !== "win32" || /\.[^\\/]+$/.test(executable)
      ? [executable]
      : (options.pathExt ?? process.env.PATHEXT ?? WINDOWS_DEFAULT_PATHEXT)
          .split(";")
          .map((ext) => ext.trim())
          .filter((ext) => ext.length > 0)
          .map((ext) => `${executable}${ext}`);
  for (const entry of rawPath.split(delimiter)) {
    const trimmed = entry.trim().replace(/^"(.*)"$/, "$1");
    if (trimmed.length === 0) continue;
    const dir = resolve(options.cwd, trimmed);
    if (isCwd(dir)) continue;
    for (const candidate of candidates) {
      const full = join(dir, candidate);
      if (lstatUnlinkedPath(full)?.isFile() === true) return full;
    }
  }
  return undefined;
}

/**
 * Spawn the user's smoke command with `shell: false` in `cwd`, bounded by
 * `timeoutMs`. On timeout or abort, kills the child process tree (POSIX process
 * group via `detached: true`; Windows `taskkill /T /F`) before resolving.
 */
export async function runSmokeCommand(params: {
  readonly command: string;
  readonly cwd: string;
  readonly timeoutMs?: number;
  readonly signal?: AbortSignal;
}): Promise<SmokeCommandResult> {
  const argv = parseSmokeCommand(params.command);
  const timeoutMs = resolveSmokeTimeoutMs(params.timeoutMs);
  if (params.signal?.aborted === true) {
    return {
      argv,
      timeoutMs,
      durationMs: 0,
      exitCode: null,
      timedOut: false,
      aborted: true,
      error: "Smoke command was cancelled before it started.",
    };
  }

  const startedAt = Date.now();
  const isWindows = process.platform === "win32";
  const { env: smokeEnv, scrubbedCount } = scrubSmokeEnvWithCount();
  const scrubbedField = scrubbedCount > 0 ? { scrubbedEnvCount: scrubbedCount } : {};
  const smokePathEnv = smokeEnv.PATH ?? smokeEnv.Path;
  let spawnTarget = argv[0]!;
  if (isWindows) {
    try {
      spawnTarget =
        resolveBareExecutableOnPath(argv[0]!, {
          cwd: params.cwd,
          ...(smokePathEnv !== undefined ? { pathEnv: smokePathEnv } : {}),
        }) ?? argv[0]!;
    } catch (error) {
      // PATH resolution can throw on a junction/symlink component or an
      // unreadable entry. Report it as a failed smoke run (not a rejected
      // promise) so the caller still rolls promoted files back.
      return {
        argv,
        timeoutMs,
        durationMs: Date.now() - startedAt,
        exitCode: null,
        timedOut: false,
        error: `Could not resolve smoke command '${argv[0]}': ${errorMessage(error)}`,
        ...scrubbedField,
      };
    }
  }

  return new Promise<SmokeCommandResult>((resolveResult) => {
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(spawnTarget, argv.slice(1), {
        cwd: params.cwd,
        env: smokeEnv,
        shell: false,
        detached: !isWindows,
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true,
      });
    } catch (error) {
      resolveResult({
        argv,
        timeoutMs,
        durationMs: Date.now() - startedAt,
        exitCode: null,
        timedOut: false,
        error: `Could not spawn smoke command: ${errorMessage(error)}`,
        ...scrubbedField,
      });
      return;
    }

    let output = "";
    let outputTruncated = false;
    const appendOutput = (chunk: Buffer | string): void => {
      const text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
      output += text;
      if (output.length > SMOKE_OUTPUT_TAIL_CHARS) {
        output = output.slice(output.length - SMOKE_OUTPUT_TAIL_CHARS);
        outputTruncated = true;
      }
    };
    child.stdout?.on("data", appendOutput);
    child.stderr?.on("data", appendOutput);

    let settled = false;
    let timedOut = false;
    let aborted = false;
    let spawnError: string | undefined;
    let graceTimer: NodeJS.Timeout | undefined;
    let drainTimer: NodeJS.Timeout | undefined;

    const killTree = (sig: NodeJS.Signals): void => {
      const pid = child.pid;
      if (pid === undefined) return;
      if (isWindows) {
        try {
          const killer = spawn("taskkill", ["/pid", String(pid), "/T", "/F"], {
            shell: false,
            windowsHide: true,
            stdio: "ignore",
          });
          killer.on("error", () => {});
          killer.unref();
        } catch {
          // Fall through to direct kill.
        }
        try {
          child.kill(sig);
        } catch {
          // Already exited.
        }
        return;
      }
      try {
        process.kill(-pid, sig);
      } catch {
        try {
          child.kill(sig);
        } catch {
          // Process group already gone.
        }
      }
    };

    const cleanup = (): void => {
      clearTimeout(timeoutTimer);
      if (graceTimer !== undefined) clearTimeout(graceTimer);
      if (drainTimer !== undefined) clearTimeout(drainTimer);
      params.signal?.removeEventListener("abort", onAbort);
    };

    const finish = (exitCode: number | null, termSignal: string | null): void => {
      if (settled) return;
      settled = true;
      cleanup();
      if (timedOut || aborted) {
        // Ensure no descendant in the process group outlives the direct child.
        killTree("SIGKILL");
      }
      child.stdout?.destroy();
      child.stderr?.destroy();
      const normalized = output.replace(/\r\n/g, "\n");
      const sanitized = sanitizeTerminalText(normalized).trimEnd();
      const error =
        spawnError ??
        (aborted ? "Smoke command was cancelled." : undefined);
      resolveResult({
        argv,
        timeoutMs,
        durationMs: Date.now() - startedAt,
        exitCode,
        ...(termSignal !== null ? { signal: termSignal } : {}),
        timedOut,
        ...(aborted ? { aborted: true } : {}),
        ...(error !== undefined ? { error } : {}),
        ...(sanitized.length > 0 ? { outputTail: sanitized } : {}),
        ...(outputTruncated ? { outputTruncated: true } : {}),
        ...scrubbedField,
      });
    };

    const terminate = (): void => {
      killTree("SIGTERM");
      graceTimer = setTimeout(() => {
        killTree("SIGKILL");
        drainTimer = setTimeout(() => {
          finish(null, "SIGKILL");
        }, SMOKE_KILL_DRAIN_MS);
        drainTimer.unref?.();
      }, SMOKE_KILL_GRACE_MS);
      graceTimer.unref?.();
    };

    const onAbort = (): void => {
      if (settled || timedOut || aborted) return;
      aborted = true;
      terminate();
    };

    const timeoutTimer = setTimeout(() => {
      if (settled || timedOut || aborted) return;
      timedOut = true;
      terminate();
    }, timeoutMs);

    params.signal?.addEventListener("abort", onAbort, { once: true });

    child.once("error", (error) => {
      spawnError = `Could not spawn smoke command '${argv[0]}': ${errorMessage(error)}`;
      if (child.pid === undefined) {
        finish(null, null);
      }
    });

    child.once("close", (code, sig) => {
      finish(code, sig);
    });
  });
}

/**
 * Run the post-apply smoke command against freshly promoted build output and,
 * on any non-zero exit, timeout, cancellation, or spawn error, automatically
 * restore the saved originals via {@link restoreAppliedOriginals}.
 *
 * Caller must hold the apply transaction lock for `stateDirectory`.
 */
export async function runSmokeGateWithRollback(params: {
  readonly projectDirectory: string;
  readonly stateDirectory: string;
  readonly command: string;
  readonly timeoutMs?: number;
  readonly signal?: AbortSignal;
}): Promise<HardenSmokeReport> {
  const result = await runSmokeCommand({
    command: params.command,
    cwd: params.projectDirectory,
    ...(params.timeoutMs !== undefined ? { timeoutMs: params.timeoutMs } : {}),
    ...(params.signal !== undefined ? { signal: params.signal } : {}),
  });
  const passed =
    result.exitCode === 0 &&
    !result.timedOut &&
    result.aborted !== true &&
    result.error === undefined;

  const common = {
    ran: true as const,
    argv: result.argv,
    timeoutMs: result.timeoutMs,
    durationMs: result.durationMs,
    exitCode: result.exitCode,
    ...(result.signal !== undefined ? { signal: result.signal } : {}),
    timedOut: result.timedOut,
    ...(result.error !== undefined ? { error: result.error } : {}),
    ...(result.outputTail !== undefined ? { outputTail: result.outputTail } : {}),
    ...(result.outputTruncated === true ? { outputTruncated: true } : {}),
    ...(result.scrubbedEnvCount !== undefined ? { scrubbedEnvCount: result.scrubbedEnvCount } : {}),
  };

  if (passed) {
    return {
      ...common,
      rolledBack: false,
    };
  }

  const rollback = restoreAppliedOriginals(params.projectDirectory, params.stateDirectory, {
    transactionAlreadyHeld: true,
  });
  const rollbackVerified =
    (rollback.status === "restored" || rollback.status === "nothing-to-restore") &&
    (rollback.skippedModified?.length ?? 0) === 0 &&
    rollback.backupsKept !== true;

  return {
    ...common,
    rolledBack: true,
    rollbackVerified,
    rollback: {
      status: rollback.status,
      ...(rollback.reason !== undefined ? { reason: rollback.reason } : {}),
      ...(rollback.restored !== undefined ? { restored: rollback.restored } : {}),
      ...(rollback.removed !== undefined ? { removed: rollback.removed } : {}),
      ...(rollback.skippedModified !== undefined ? { skippedModified: rollback.skippedModified } : {}),
      ...(rollback.backupsKept !== undefined ? { backupsKept: rollback.backupsKept } : {}),
      ...(rollback.backupDirectory !== undefined ? { backupDirectory: rollback.backupDirectory } : {}),
    },
  };
}
