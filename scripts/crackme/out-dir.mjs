/**
 * The CrackMe build scripts `rm -rf` their output directory before writing the
 * hardened bundle. `--out` is a plain argv value, so `--out .`, `--out ..` or
 * `--out ~` would delete the checkout, its parent, or the home directory with no
 * prompt and no backup. Refuse the directories whose removal is never intended.
 */
import { homedir } from "node:os";
import { isAbsolute, parse, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(new URL("../..", import.meta.url)));

/** `candidate` is `target` itself or one of its parents. */
function isAncestorOrSelf(candidate, target) {
  const rel = relative(candidate, target);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

/**
 * Returns the resolved output directory, or throws when deleting it would take
 * the repository, the home directory, the working directory, or a filesystem root
 * with it.
 */
/**
 * Value following `flag` in a builder argv, or `undefined` when the flag is
 * absent. A flag present without a value (last argv entry, or followed by
 * another flag) is a usage error worth naming — feeding `undefined` to
 * `resolve()` instead surfaces a raw ERR_INVALID_ARG_TYPE stack.
 */
export function resolveOutArg(argv, flag = "--out") {
  const idx = argv.indexOf(flag);
  if (idx < 0) return undefined;
  const value = argv[idx + 1];
  if (value === undefined || value.startsWith("-")) {
    throw new Error(`${flag} needs a directory`);
  }
  return value;
}

export function assertSafeChallengeOutDir(outDir, flag = "--out") {
  if (typeof outDir !== "string" || outDir.trim().length === 0) {
    throw new Error(`${flag} needs a directory`);
  }
  const target = resolve(outDir);
  if (parse(target).root === target) {
    throw new Error(`${flag} ${target} is a filesystem root; the build deletes its output directory, so refusing.`);
  }
  const protectedPaths = [
    ["the repository root", ROOT],
    ["your home directory", homedir()],
    ["this process's working directory", process.cwd()],
  ];
  for (const [label, path] of protectedPaths) {
    if (isAncestorOrSelf(target, resolve(path))) {
      throw new Error(
        `${flag} ${target} is ${label} or one of its parents; the build deletes its output directory, so refusing. ` +
          "Pass a dedicated directory such as challenge/v9/.fixture.",
      );
    }
  }
  return target;
}