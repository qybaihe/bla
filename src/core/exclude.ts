/**
 * Compile an `exclude` list into a matcher over project-relative POSIX paths.
 *
 * gitignore-like, deliberately small. A pattern containing a slash is anchored
 * at the project root and also excludes everything beneath a matching
 * directory (`dist/vendor`, `dist/chunks/heavy-*.js`); a pattern without one
 * matches any path segment (`vendor`, `*.min.js`). A single star stays inside
 * one segment, a double star crosses segments, `?` is one character. There is
 * no negation.
 */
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
    let source = "";
    for (let i = 0; i < pattern.length; i++) {
      const ch = pattern[i]!;
      if (ch === "*") {
        if (pattern[i + 1] === "*") {
          i++;
          if (pattern[i + 1] === "/") {
            i++;
            source += "(?:.*/)?";
          } else {
            source += ".*";
          }
        } else {
          source += "[^/]*";
        }
      } else if (ch === "?") {
        source += "[^/]";
      } else {
        source += ch.replace(/[.+^${}()|[\]\\]/g, "\\$&");
      }
    }
    compiled.push({ anchored: pattern.includes("/"), re: new RegExp(`^${source}$`) });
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
