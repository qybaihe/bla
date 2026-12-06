/**
 * Compile an `exclude` list into a matcher over project-relative POSIX paths.
 *
 * gitignore-like, deliberately small. A pattern containing a slash is anchored
 * at the project root and also excludes everything beneath a matching
 * directory (`dist/vendor`, `dist/chunks/heavy-*.js`); a pattern without one
 * matches any path segment (`vendor`, `*.min.js`). A single star stays inside
 * one segment, a double star crosses segments, `?` is one character. There is
 * no negation.
 *
 * The glob itself is compiled by `globToRegExp`, which consumes a whole `*` run
 * before emitting one fragment. The patterns are project-supplied (`.blarc`,
 * `bla.config.json`, `package.json#bla`), so emitting one fragment per `*` would
 * turn `**********x` into chained `.*` quantifiers that backtrack exponentially
 * on a name that does not match — blocking discovery, and with it the
 * single-threaded MCP server, with no cancellation point.
 */
import { globToRegExp } from "./sibling-globs.js";

export function compileExcludeMatcher(
  patterns: readonly string[] | undefined,
): ((relativePath: string) => boolean) | undefined {
  const compiled: { readonly anchored: boolean; readonly re: RegExp }[] = [];
  for (const raw of patterns ?? []) {
    const pattern = raw
      .trim()
      .replaceAll("\\", "/")
      .replace(/^(?:\.\/)+/, "")
      .replace(/\/+$/, "");
    if (pattern.length === 0) continue;
    compiled.push({ anchored: pattern.includes("/"), re: globToRegExp(pattern) });
  }
  if (compiled.length === 0) return undefined;
  return (relativePath: string): boolean => {
    const rel = relativePath.replaceAll("\\", "/");
    const segments = rel.split("/");
    for (const { anchored, re } of compiled) {
      if (anchored) {
        // The path itself, or any directory above it.
        for (let end = segments.length; end >= 1; end--) {
          if (re.test(segments.slice(0, end).join("/"))) return true;
        }
      } else if (segments.some((segment) => re.test(segment))) {
        return true;
      }
    }
    return false;
  };
}
