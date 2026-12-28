import { relative, resolve, sep } from "node:path";
import { walkBounded } from "./walk.js";

const restrictedDirectories = new Set(["node_modules", ".git"]);

/**
 * Wildcard fragments allowed inside one path segment. Each one compiles to a
 * quantifier that can absorb the same characters as the next, so a chain of
 * them backtracks exponentially on a segment that fails to match. Measured on a
 * failing 200-character segment: 3 chained fragments ≈ 4 ms, 4 ≈ 190 ms, and
 * 5 ≈ 8.9 s — and the exclude matcher runs the pattern against every discovered
 * path. Three still compiles the shapes people write (`*-*-*.min.js`).
 */
const MAX_GLOB_WILDCARDS_PER_SEGMENT = 3;

/**
 * Compiles a forward-slash glob (`*`, `?`, double-star) anchored to a root
 * directory into an anchored regular expression over POSIX-style relative
 * paths.
 *
 * - double-star followed by a slash matches zero or more directory segments
 * - double-star matches across directory separators
 * - `*` matches within one segment
 * - `?` matches a single non-separator character
 *
 * Throws when one segment chains more than
 * {@link MAX_GLOB_WILDCARDS_PER_SEGMENT} wildcards: such a pattern is a
 * backtracking hazard rather than a usable glob.
 */
export function globToRegExp(pattern: string): RegExp {
  let out = "";
  let chainedWildcards = 0;
  let chainedGlobstars = 0;
  const rejectTooComplex = (): never => {
    // The pattern is project/config-supplied; echo only a clipped head so a
    // pathological pattern cannot flood the tool error that reports it.
    const shown = pattern.length > 40 ? `${pattern.slice(0, 40)}…` : pattern;
    throw new Error(
      `glob pattern too complex: "${shown}" chains more than ${MAX_GLOB_WILDCARDS_PER_SEGMENT} wildcards in one path segment; such a pattern backtracks exponentially instead of matching`,
    );
  };
  const countWildcard = (): void => {
    chainedWildcards += 1;
    if (chainedWildcards > MAX_GLOB_WILDCARDS_PER_SEGMENT) {
      rejectTooComplex();
    }
  };
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]!;
    if (ch === "*") {
      // Consume the whole run first. Emitting one fragment per `*` chains
      // nested quantifiers, and `**********x` then backtracks exponentially on
      // a name that does not match.
      let end = i;
      while (pattern[end] === "*") end += 1;
      if (end - i >= 2) {
        if (pattern[end] === "/") {
          out += "(?:.*/)?";
          i = end;
          // A `**/` segment is itself a wildcard that can absorb any number of
          // separators. Resetting the counter here let `**/**/**/**/x` chain
          // unbounded `(?:.*/)?` fragments and backtrack exponentially.
          chainedGlobstars += 1;
          if (chainedGlobstars > MAX_GLOB_WILDCARDS_PER_SEGMENT) rejectTooComplex();
          chainedWildcards = 0;
        } else {
          out += ".*";
          i = end - 1;
          chainedGlobstars = 0;
          countWildcard();
        }
      } else {
        out += "[^/]*";
        i = end - 1;
        chainedGlobstars = 0;
        countWildcard();
      }
      continue;
    }
    if (ch !== "?") chainedGlobstars = 0;
    if (ch === "?") {
      out += "[^/]";
      continue;
    }
    // A separator ends the chain: the next wildcard cannot absorb this one's
    // characters, so it cannot multiply the backtracking paths.
    if (ch === "/") chainedWildcards = 0;
    if ("\\^$.|+()[]{}".includes(ch)) {
      out += `\\${ch}`;
      continue;
    }
    out += ch;
  }
  return new RegExp(`^${out}$`);
}

const SIBLING_GLOB_MAX_DEPTH = 16;
const SIBLING_GLOB_MAX_FILES = 100_000;

/**
 * Result of a sibling-glob expansion. `truncated` is true when the bounded walk
 * stopped at its depth or file cap instead of listing the whole tree, so a
 * caller that pins these siblings can say the set is incomplete.
 */
export interface SiblingGlobExpansion {
  readonly paths: string[];
  readonly truncated: boolean;
}

/**
 * Expands glob patterns against files under `root` (bounded, symlink-safe
 * walk). Returns absolute paths sorted by the stable walk order.
 *
 * `onError` receives a read error or an `EMAXDEPTH` cutoff; `onTruncated`
 * receives the `maxFiles` cutoff. Use {@link expandSiblingGlobsWithStatus} when
 * the caller only needs a single `truncated` flag.
 */
export function expandSiblingGlobs(
  root: string,
  patterns: readonly string[],
  onError?: (path: string, error: Error) => void,
  onTruncated?: (path: string) => void,
): string[] {
  const rules = patterns.filter((pattern) => pattern.length > 0).map((pattern) => {
    const parts = pattern.split("/");
    const explicitDirectories = parts.slice(0, -1).flatMap((part, index) =>
      restrictedDirectories.has(part) ? [globToRegExp(parts.slice(0, index + 1).join("/"))] : [],
    );
    return { file: globToRegExp(pattern), explicitDirectories };
  });
  if (rules.length === 0) return [];
  const absRoot = resolve(root);
  const relativeParts = (path: string): string[] => relative(absRoot, path).split(sep);
  const restrictedPrefixes = (parts: string[]): string[] => parts.flatMap((part, index) =>
    restrictedDirectories.has(part) ? [parts.slice(0, index + 1).join("/")] : [],
  );
  const explicitlyAllows = (prefixes: string[], directories: RegExp[]): boolean =>
    prefixes.every((prefix) => directories.some((re) => re.test(prefix)));
  return walkBounded(absRoot, {
    maxDepth: SIBLING_GLOB_MAX_DEPTH,
    maxFiles: SIBLING_GLOB_MAX_FILES,
    sortEntries: true,
    skipDir: (path, name) => {
      if (!restrictedDirectories.has(name)) return name.startsWith(".");
      const prefixes = restrictedPrefixes(relativeParts(path));
      return !rules.some((rule) => explicitlyAllows(prefixes, rule.explicitDirectories));
    },
    accept: (path) => {
      const parts = relativeParts(path);
      const rel = parts.join("/");
      const prefixes = restrictedPrefixes(parts.slice(0, -1));
      return rules.some((rule) => rule.file.test(rel) && explicitlyAllows(prefixes, rule.explicitDirectories));
    },
    ...(onError !== undefined ? { onError } : {}),
    ...(onTruncated !== undefined ? { onTruncated } : {}),
  });
}

/**
 * Like {@link expandSiblingGlobs}, but also reports whether the walk hit its
 * cutoff. Depth and read-error cutoffs arrive through `onError`, and the file
 * cap arrives through `onTruncated` only when more matching entries remained.
 */
export function expandSiblingGlobsWithStatus(
  root: string,
  patterns: readonly string[],
): SiblingGlobExpansion {
  let truncated = false;
  const markTruncated = (): void => {
    truncated = true;
  };
  const paths = expandSiblingGlobs(root, patterns, markTruncated, markTruncated);
  return { paths, truncated };
}
