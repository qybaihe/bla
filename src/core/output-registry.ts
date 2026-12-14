/**
 * Which files on this machine did BLA itself write?
 *
 * Hardened output is full of deliberate bait: decoy routes, attestation
 * strings, per-byte comparison tables. Fed back into BLA it reads as an
 * unprotected program with a hundred plaintext secrets and a lane-independent
 * gate — so `bla_harden` after a `bla_defend` that wrote `dist/app.hard.js`
 * refused the run on BLA's own decoys, and `bla_lint` told the agent to
 * "refactor" a file nobody should edit. Skipping `.bla-hardened/` by name does
 * not cover an explicit output path or build output promoted in place.
 *
 * Hardened files carry no in-band marker (a recognisable signature would be a
 * gift to the reverse engineer), so recognition is out-of-band: every user
 * facing write records the SHA-256 of what it wrote in a per-user state
 * directory. A file is "BLA output" exactly while its bytes are still the ones
 * BLA wrote — rebuild or edit it and it is an ordinary input again.
 *
 * Layout: `<state root>/outputs/<byte size>/<sha256>` (empty marker files). The
 * size level lets a lookup reject nearly every file with one `stat`, without
 * hashing it. Everything here is best effort: a read-only cache directory
 * must never fail a hardening run.
 */

import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir, platform } from "node:os";
import { join, relative, resolve, sep } from "node:path";
import { walkBounded } from "./walk.js";

const OUTPUTS_DIR_NAME = "outputs";
/** Local HMAC secret file inside the state root; never leaves this machine. */
const REGISTRY_KEY_FILE_NAME = "registry.key";

/**
 * How a file's registry marker classified:
 * - `authenticated`: marker contents are a valid HMAC under the state-root
 *   secret — written by a BLA run on this machine.
 * - `legacy-unverified`: the pre-HMAC empty marker. Still honored for
 *   compatibility (existing registries), but anyone who could write the
 *   state dir could have planted it — reports name these instead of
 *   skipping silently.
 * - `unknown`: no marker, unreadable marker, or contents that are neither
 *   empty nor a valid HMAC.
 */
export type BlaOutputClassification = "authenticated" | "legacy-unverified" | "unknown";

const registryKeyCache = new Map<string, Buffer>();

function markerHmac(stateRootAbs: string, size: number, sha256: string): string {
  return createHmac("sha256", registryKey(stateRootAbs))
    .update(`${size}:${sha256}`, "utf8")
    .digest("hex");
}

/**
 * Load (or mint) the state-root-local HMAC secret. Best effort like the
 * rest of the registry: returns a zero key when the state dir is
 * unwritable, which makes fresh markers classify as legacy-grade rather
 * than failing the run.
 */
function registryKey(stateRootAbs: string): Buffer {
  const cached = registryKeyCache.get(stateRootAbs);
  if (cached) return cached;
  const keyPath = join(stateRootAbs, REGISTRY_KEY_FILE_NAME);
  try {
    const existing = readFileSync(keyPath);
    if (existing.length >= 16) {
      registryKeyCache.set(stateRootAbs, existing);
      return existing;
    }
  } catch {
    /* mint below */
  }
  try {
    mkdirSync(stateRootAbs, { recursive: true });
    const minted = randomBytes(32);
    writeFileSync(keyPath, minted, { flag: "wx", mode: 0o600 });
    registryKeyCache.set(stateRootAbs, minted);
    return minted;
  } catch {
    try {
      const existing = readFileSync(keyPath);
      if (existing.length >= 16) {
        registryKeyCache.set(stateRootAbs, existing);
        return existing;
      }
    } catch {
      /* fall through to the zero key */
    }
    const zero = Buffer.alloc(32);
    registryKeyCache.set(stateRootAbs, zero);
    return zero;
  }
}
/** Prune only once the registry is large; markers are empty files. */
const PRUNE_THRESHOLD_DIRS = 4096;
const PRUNE_MAX_AGE_MS = 120 * 24 * 60 * 60 * 1000;

/**
 * Per-user BLA state root. `BLA_STATE_DIR` overrides it (tests, sandboxes, CI
 * caches); an explicit `stateRoot` argument overrides both.
 */
export function resolveBlaStateRoot(stateRoot?: string): string {
  if (stateRoot !== undefined && stateRoot.trim().length > 0) return resolve(stateRoot);
  const override = process.env.BLA_STATE_DIR;
  if (override !== undefined && override.trim().length > 0) return resolve(override);
  const home = homedir();
  if (platform() === "darwin") return join(home, "Library", "Caches", "bla-agents");
  if (platform() === "win32") {
    const local = process.env.LOCALAPPDATA;
    return join(
      local !== undefined && local.length > 0 ? local : join(home, "AppData", "Local"),
      "bla-agents",
    );
  }
  const xdg = process.env.XDG_CACHE_HOME;
  return join(xdg !== undefined && xdg.length > 0 ? xdg : join(home, ".cache"), "bla-agents");
}

/** Hash cache: a lint run asks about the same file once per gate. */
interface FileFingerprint {
  readonly size: number;
  readonly mtimeMs: number;
  readonly ctimeMs: number;
  readonly ino: number;
}
const hashCache = new Map<string, FileFingerprint & { sha256: string }>();
const HASH_CACHE_LIMIT = 4096;

/** Hash in bounded chunks: a project may contain a file far larger than RAM. */
const HASH_CHUNK_BYTES = 1024 * 1024;

function sha256OfFile(path: string): string {
  const hash = createHash("sha256");
  const fd = openSync(path, "r");
  try {
    const chunk = Buffer.allocUnsafe(HASH_CHUNK_BYTES);
    for (;;) {
      const read = readSync(fd, chunk, 0, HASH_CHUNK_BYTES, null);
      if (read === 0) break;
      hash.update(chunk.subarray(0, read));
    }
  } finally {
    closeSync(fd);
  }
  return hash.digest("hex");
}

function storeHash(path: string, stat: FileFingerprint, sha256: string): string {
  if (hashCache.size >= HASH_CACHE_LIMIT) hashCache.clear();
  hashCache.set(path, {
    size: stat.size,
    mtimeMs: stat.mtimeMs,
    ctimeMs: stat.ctimeMs,
    ino: stat.ino,
    sha256,
  });
  return sha256;
}

function sha256Cached(path: string, stat: FileFingerprint): string {
  const hit = hashCache.get(path);
  if (
    hit !== undefined &&
    hit.size === stat.size &&
    hit.mtimeMs === stat.mtimeMs &&
    hit.ctimeMs === stat.ctimeMs &&
    hit.ino === stat.ino
  ) {
    return hit.sha256;
  }
  return storeHash(path, stat, sha256OfFile(path));
}

function pruneOutputs(outputsRoot: string): void {
  let names: string[];
  try {
    names = readdirSync(outputsRoot);
  } catch {
    return;
  }
  if (names.length <= PRUNE_THRESHOLD_DIRS) return;
  const cutoff = Date.now() - PRUNE_MAX_AGE_MS;
  for (const name of names) {
    const dir = join(outputsRoot, name);
    try {
      if (statSync(dir).mtimeMs < cutoff) rmSync(dir, { recursive: true, force: true });
    } catch {
      /* raced with another process — nothing to do */
    }
  }
}

/**
 * Record that `path` currently holds bytes BLA wrote. Never throws.
 */
export function registerBlaOutput(path: string, stateRoot?: string): void {
  try {
    const abs = resolve(path);
    const stat = statSync(abs);
    if (!stat.isFile()) return;
    // BLA just wrote this path — possibly in place over bytes hashed earlier
    // in the same run, at the same length and within one filesystem timestamp
    // tick (NTFS `ChangeTime`). Always hash the written bytes fresh instead of
    // trusting the stat-keyed read cache.
    const sha256 = storeHash(abs, stat, sha256OfFile(abs));
    const stateRootAbs = resolveBlaStateRoot(stateRoot);
    const outputsRoot = join(stateRootAbs, OUTPUTS_DIR_NAME);
    const sizeDir = join(outputsRoot, String(stat.size));
    const marker = join(sizeDir, sha256);
    const mac = markerHmac(stateRootAbs, stat.size, sha256);
    if (existsSync(marker)) {
      // Upgrade a legacy empty marker in place: we just wrote these bytes,
      // so the marker can now carry authorship proof.
      try {
        const current = readFileSync(marker, "utf8").trim();
        if (current !== mac) writeFileSync(marker, mac, "utf8");
      } catch {
        /* raced with another writer; either form classifies no worse */
      }
      return;
    }
    mkdirSync(sizeDir, { recursive: true });
    const fd = openSync(marker, "wx");
    try {
      writeFileSync(fd, mac, "utf8");
    } finally {
      closeSync(fd);
    }
    pruneOutputs(outputsRoot);
  } catch {
    /* best effort — an unwritable cache must not fail the run */
  }
}

/**
 * Classify `path` against the registry (see {@link BlaOutputClassification}).
 * Never throws; an unreadable file or registry answers `"unknown"`.
 */
export function classifyBlaOutput(
  path: string,
  stateRoot?: string,
): BlaOutputClassification {
  try {
    const abs = resolve(path);
    const stat = statSync(abs);
    if (!stat.isFile()) return "unknown";
    const stateRootAbs = resolveBlaStateRoot(stateRoot);
    const sizeDir = join(stateRootAbs, OUTPUTS_DIR_NAME, String(stat.size));
    if (!existsSync(sizeDir)) return "unknown";
    const sha256 = sha256Cached(abs, stat);
    const marker = join(sizeDir, sha256);
    if (!existsSync(marker)) return "unknown";
    const contents = readFileSync(marker, "utf8").trim();
    if (contents.length === 0) return "legacy-unverified";
    const expected = Buffer.from(markerHmac(stateRootAbs, stat.size, sha256), "utf8");
    const actual = Buffer.from(contents, "utf8");
    const valid =
      actual.length === expected.length && timingSafeEqual(actual, expected);
    return valid ? "authenticated" : "unknown";
  } catch {
    return "unknown";
  }
}

/**
 * `true` while `path` still holds exactly the bytes a BLA run on this machine
 * wrote. Never throws; an unreadable file or registry answers `false`.
 * Legacy empty markers count (compatibility); callers that report skips
 * should use {@link classifyBlaOutput} to name them.
 */
export function isKnownBlaOutput(path: string, stateRoot?: string): boolean {
  return classifyBlaOutput(path, stateRoot) !== "unknown";
}

/**
 * BLA output files under `directory` (project-relative POSIX paths, sorted,
 * capped) — what a directory lint leaves out. `.bla-hardened/` is skipped by
 * name everywhere, so it is not listed.
 */
/**
 * Shared walk behind both public listings. `cutOff` is true when the walk could
 * not see the whole tree: it hit the file cap, a directory was deeper than the
 * depth bound, or a directory/file could not be read. Returning a shorter list
 * without that marker is how an inventory understates itself.
 */
function walkKnownBlaOutputs(
  root: string,
  options: { readonly stateRoot?: string; readonly maxListed: number },
): { readonly paths: string[]; readonly cutOff: boolean } {
  try {
    if (!existsSync(join(resolveBlaStateRoot(options.stateRoot), OUTPUTS_DIR_NAME))) {
      return { paths: [], cutOff: false };
    }
    if (!statSync(root).isDirectory()) return { paths: [], cutOff: false };
  } catch {
    return { paths: [], cutOff: false };
  }
  let cutOff = false;
  const paths = walkBounded(root, {
    maxDepth: 8,
    maxFiles: options.maxListed,
    skipDirs: new Set(["node_modules", ".git", ".bla-hardened"]),
    skipHiddenDirs: true,
    sortEntries: true,
    accept: (full) => isKnownBlaOutput(full, options.stateRoot),
    onError: () => {
      cutOff = true;
    },
    onTruncated: () => {
      cutOff = true;
    },
  });
  return { paths, cutOff };
}

export function listKnownBlaOutputs(
  directory: string,
  options: { readonly stateRoot?: string; readonly maxListed?: number } = {},
): string[] {
  const root = resolve(directory);
  const { paths } = walkKnownBlaOutputs(root, { ...options, maxListed: options.maxListed ?? 24 });
  return paths.map((full) => relative(root, full).split(sep).join("/"));
}

export interface KnownBlaOutputListing {
  /** Project-relative POSIX paths, sorted, at most `maxListed` of them. */
  readonly listed: readonly string[];
  /** True when the walk stopped at the cap, so `listed` is a prefix of more. */
  readonly truncated: boolean;
}

/**
 * `listKnownBlaOutputs` plus the answer to "was that list cut off?". The walker
 * stops at its file cap silently, so a caller that reports a count — the
 * packaging gate says how many hardened outputs it did not lint — needs the
 * marker to avoid understating a large tree.
 */
export function listKnownBlaOutputsWithStatus(
  directory: string,
  options: { readonly stateRoot?: string; readonly maxListed?: number } = {},
): KnownBlaOutputListing {
  const root = resolve(directory);
  const maxListed = options.maxListed ?? 24;
  const { paths, cutOff } = walkKnownBlaOutputs(root, { ...options, maxListed: maxListed + 1 });
  // `listed` stays project-relative, like the plain listing.
  const listed = paths
    .slice(0, maxListed)
    .map((full) => relative(root, full).split(sep).join("/"));
  return { listed, truncated: cutOff || paths.length > maxListed };
}

/** Directory-walk filter: drop files that are BLA's own output. */
export function withoutKnownBlaOutputs(
  paths: readonly string[],
  stateRoot?: string,
): string[] {
  return paths.filter((path) => !isKnownBlaOutput(path, stateRoot));
}
