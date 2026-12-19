/**
 * The CrackMe build scripts `rm -rf` their output directory before writing the
 * hardened bundle. `--out` is a plain argv value, so `--out .`, `--out ..` or
 * `--out ~` would delete the checkout, its parent, or the home directory with no
 * prompt and no backup. Refuse the directories whose removal is never intended.
 */
import { homedir } from "node:os";
import { isAbsolute, parse, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(new URL("../..", import.meta.url)));
const ROOT_WITH_SEP = ROOT.endsWith(sep) ? ROOT : ROOT + sep;

/** `candidate` is `target` itself or one of its parents. */
function isAncestorOrSelf(candidate, target) {
  const rel = relative(candidate, target);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

/**
 * Returns the resolved output directory, or throws when deleting it would take
 * the repository, the home directory, the working directory, or a filesystem root
 * with it. Any absolute path outside the repo/challenge scratch tree is refused:
 * the build deletes the output directory before writing it, so `--out` pointing
 * at another user's checkout or an unrelated directory would delete it with no
 * prompt and no backup.
 */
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
  // Any absolute path outside the repo/challenge scratch tree can delete another
  // user's checkout or an unrelated directory with no prompt and no backup.
  const targetRel = relative(ROOT, target);
  const underRepo = targetRel !== "" && !targetRel.startsWith("..") && !isAbsolute(targetRel);
  const underChallenge = targetRel.startsWith("challenge" + sep);
  if (!underRepo && !underChallenge) {
    throw new Error(
      `${flag} ${target} is outside the repository scratch tree; refusing to delete an unrelated directory. ` +
        "Pass a dedicated directory under the repo (e.g. challenge/v9/.fixture).",
    );
  }
  return target;
}