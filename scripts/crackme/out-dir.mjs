/**
 * The CrackMe build scripts `rm -rf` their output directory before writing the
 * hardened bundle. `--out` is a plain argv value, so `--out .`, `--out ..` or
 * `--out ~` would delete the checkout, its parent, or the home directory with no
 * prompt and no backup. Refuse the directories whose removal is never intended.
 */
import { homedir } from "node:os";
import { lstatSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join, parse, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(new URL("../..", import.meta.url)));

/** `candidate` is `target` itself or one of its parents. */
function isAncestorOrSelf(candidate, target) {
  const rel = relative(candidate, target);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

/**
 * The lexical `target` may run through a symlink/junction that points somewhere
 * else entirely; `rmSync(target, { recursive: true })` follows that link and
 * deletes the real directory. Resolve the nearest existing ancestor to its
 * physical path and refuse when it differs from the lexical path, so a delete
 * can only land in the directory the operator named.
 */
function physicalOutDir(target, flag) {
  const missing = [];
  let current = target;
  for (;;) {
    try {
      lstatSync(current);
      break;
    } catch {
      const parent = dirname(current);
      if (parent === current) return target;
      missing.unshift(current.slice(parent.length).replace(/^[\\/]+/, ""));
      current = parent;
    }
  }
  const real = realpathSync(current);
  const lexical = resolve(current);
  const same =
    process.platform === "win32"
      ? real.toLowerCase() === lexical.toLowerCase()
      : real === lexical;
  if (!same) {
    throw new Error(
      `${flag} ${target} goes through a symbolic link (${lexical} → ${real}); the build deletes its output directory, so refusing. Pass a dedicated directory such as challenge/v9/.fixture.`,
    );
  }
  return join(real, ...missing);
}

/**
 * Returns the resolved output directory, or throws when deleting it would take
 * the repository, the home directory, the working directory, or a filesystem root
 * with it.
 */
export function assertSafeChallengeOutDir(outDir, flag = "--out") {
  if (typeof outDir !== "string" || outDir.trim().length === 0) {
    throw new Error(`${flag} needs a directory`);
  }
  const target = resolve(outDir);
  if (parse(target).root === target) {
    throw new Error(`${flag} ${target} is a filesystem root; the build deletes its output directory, so refusing.`);
  }
  const physical = physicalOutDir(target, flag);
  const protectedPaths = [
    ["the repository root", ROOT],
    ["your home directory", homedir()],
    ["this process's working directory", process.cwd()],
  ];
  for (const [label, path] of protectedPaths) {
    const resolvedProtected = resolve(path);
    if (isAncestorOrSelf(target, resolvedProtected) || isAncestorOrSelf(physical, resolvedProtected)) {
      throw new Error(
        `${flag} ${target} is ${label} or one of its parents; the build deletes its output directory, so refusing. ` +
          "Pass a dedicated directory such as challenge/v9/.fixture.",
      );
    }
  }
  return target;
}