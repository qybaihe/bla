import { readdirSync, statSync } from "node:fs";
import { join } from "node:path";

export interface BoundedWalkOptions {
  /** Maximum directory depth to descend (root = 0). */
  readonly maxDepth: number;
  /** Stop after this many accepted files. Use Number.MAX_SAFE_INTEGER for no cap. */
  readonly maxFiles: number;
  readonly skipDirs?: ReadonlySet<string>;
  /** Do not descend into a subdirectory for which this returns true. */
  readonly skipDir?: (fullPath: string, name: string) => boolean;
  /** Skip directories whose name starts with "." (hidden files are still allowed). */
  readonly skipHiddenDirs?: boolean;
  /** Sort directory entries by name for stable, platform-independent paging. */
  readonly sortEntries?: boolean;
  /**
   * Descend into a directory at exactly `maxDepth`. Default true. Set false to
   * match walkers that treat `maxDepth` as the last depth they inspect.
   */
  readonly descendAtMaxDepth?: boolean;
  /** When set, files larger than this are skipped (requires an extra stat). */
  readonly maxFileBytes?: number;
  /** Final filter; called only for regular files before they are pushed. */
  readonly accept?: (fullPath: string, name: string) => boolean;
  /**
   * Called when a directory listing or per-file stat fails, or when a
   * subdirectory is skipped because it exceeds `maxDepth` (`code: "EMAXDEPTH"`).
   * Without this callback those cutoffs are still treated as an empty directory,
   * so scans that must stay honest about incomplete inventories should pass a collector.
   */
  readonly onError?: (path: string, error: Error) => void;
  /**
   * Called once when the walk stops because it reached `maxFiles`, so a caller
   * that must stay honest about an incomplete inventory can say the file list is
   * a lower bound. Reported only through this callback so existing callers keep
   * their current behaviour; `out.length === maxFiles` is not by itself proof of
   * a cutoff (the tree may hold exactly that many files).
   */
  readonly onTruncated?: (path: string) => void;
}

/**
 * Bounded, symlink-safe directory walk shared by discovery and packaging lints.
 * Directory symlinks are not descended because `Dirent.isDirectory()` is false
 * for them. Read errors are reported through `onError` when provided and
 * otherwise treated as an empty directory.
 */
export function walkBounded(root: string, options: BoundedWalkOptions): string[] {
  const out: string[] = [];
  const {
    maxDepth,
    maxFiles,
    skipDirs,
    skipDir,
    skipHiddenDirs = false,
    sortEntries = false,
    descendAtMaxDepth = true,
    maxFileBytes,
    accept,
    onError,
    onTruncated,
  } = options;

  let reportedTruncation = false;
  const reportFileCap = (dir: string): void => {
    if (reportedTruncation) return;
    reportedTruncation = true;
    onTruncated?.(dir);
  };

  const visit = (dir: string, depth: number): void => {
    if (depth > maxDepth) return;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch (error) {
      onError?.(dir, error as Error);
      return;
    }
    if (sortEntries) {
      entries = entries.slice().sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (skipDirs?.has(entry.name)) continue;
        if (skipHiddenDirs && entry.name.startsWith(".")) continue;
        const fullDir = join(dir, entry.name);
        if (skipDir?.(fullDir, entry.name) === true) continue;
        if ((!descendAtMaxDepth && depth >= maxDepth) || depth + 1 > maxDepth) {
          onError?.(
            fullDir,
            Object.assign(new Error(`Directory depth exceeds maxDepth (${maxDepth})`), {
              code: "EMAXDEPTH",
            }),
          );
          continue;
        }
        // Report the file cap only when it actually cuts off an acceptable
        // file: a tree holding exactly `maxFiles` accepted files followed
        // only by skipped entries — or subtrees holding no acceptable file —
        // is a complete walk, not a cutoff. Subtrees are therefore still
        // visited at the cap; the file branch below reports the cap when it
        // meets the first acceptable file it cannot keep.
        visit(fullDir, depth + 1);
        continue;
      }
      if (!entry.isFile()) continue;
      const full = join(dir, entry.name);
      if (maxFileBytes !== undefined) {
        let size: number;
        try {
          const stat = statSync(full);
          if (!stat.isFile()) continue;
          size = stat.size;
        } catch (error) {
          onError?.(full, error as Error);
          continue;
        }
        if (size > maxFileBytes) continue;
      }
      if (accept !== undefined && !accept(full, entry.name)) continue;
      if (out.length >= maxFiles) {
        reportFileCap(dir);
        return;
      }
      out.push(full);
    }
  };

  visit(root, 0);
  return out;
}

/**
 * Options shared by all discovery-based packaging lints. Each lint supplies its
 * own `accept` predicate (e.g. `/\.wasm$/`, `JS_EXT`, entitlement-shaped names)
 * and its own `maxDepth`/`maxFiles` limits, so no two lints re-implement the
 * recursive directory walk themselves.
 */
export interface LintDiscoveryOptions {
  readonly root: string;
  readonly maxDepth: number;
  readonly maxFiles: number;
  readonly skipDirs?: ReadonlySet<string>;
  /** Per-lint file acceptance filter. Defaults to accepting every regular file. */
  readonly accept?: (fullPath: string, name: string) => boolean;
  /** Collects honesty notes (depth cap, file cap, unreadable dirs). */
  readonly onNote?: (note: string) => void;
}

/**
 * Shared directory discovery for packaging-gate lints. Walks `root` bounded by
 * `maxDepth`/`maxFiles`, skips hidden dirs and `skipDirs`, applies the per-lint
 * `accept` predicate, and reports cut-offs (depth cap, file cap, unreadable
 * directory) through `onNote` so an empty finding list never reads as a clean
 * scan. Callers apply `withoutKnownBlaOutputs()` on the result themselves.
 */
export function discoverLintCandidates(options: LintDiscoveryOptions): string[] {
  const walked = walkBounded(options.root, {
    maxDepth: options.maxDepth,
    maxFiles: options.maxFiles,
    skipDirs: options.skipDirs,
    skipHiddenDirs: true,
    sortEntries: true,
    onError: (path, error) => {
      options.onNote?.(`cannot read ${path}: ${error.message}`);
    },
    accept: (full, name) => {
      if (name.startsWith(".")) return false;
      if (options.skipDirs?.has(name)) return false;
      return options.accept ? options.accept(full, name) : true;
    },
    onTruncated: () => {
      options.onNote?.(`walk stopped at the file limit (${options.maxFiles})`);
    },
  });
  return walked;
}
