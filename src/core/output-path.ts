import { lstatSync, realpathSync, statSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

const realpath = realpathSync.native ?? realpathSync;

function exists(path: string): boolean {
  try {
    lstatSync(path);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw error;
  }
}

export function physicalPath(path: string): string {
  const suffix: string[] = [];
  let ancestor = resolve(path);
  while (!exists(ancestor)) {
    suffix.unshift(basename(ancestor));
    const parent = dirname(ancestor);
    if (parent === ancestor) throw new Error(`Cannot resolve output path: ${path}`);
    ancestor = parent;
  }
  return join(realpath(ancestor), ...suffix);
}

function containsPath(parent: string, path: string): boolean {
  const rel = relative(parent, path);
  return !isAbsolute(rel) && rel !== ".." && !rel.startsWith(`..${sep}`);
}

function assertNoSymlinkedOutputParents(
  input: string,
  output: string,
  inPlace = false,
): void {
  const source = resolve(input);
  // For in-place overwrites every ancestor matters: the caller is asking to
  // write through the output path itself, which may be a symlink to a
  // sensitive file. For non-in-place output, stop once we reach an ancestor
  // that contains the input (shared ancestry already chosen by the caller).
  for (
    let parent = dirname(resolve(output));
    inPlace || !containsPath(parent, source);
    parent = dirname(parent)
  ) {
    const state = lstatSync(parent, { throwIfNoEntry: false });
    if (state?.isSymbolicLink()) {
      const macSystemAlias = process.platform === "darwin" &&
        ["/var", "/tmp", "/etc"].includes(parent) &&
        realpath(parent) === `/private${parent}`;
      if (!macSystemAlias) {
        throw new Error(`Refusing symlinked output ancestor: ${parent}`);
      }
    }
    if (parent === dirname(parent)) break;
  }
  // Check the lexical output path itself: output may be a symlink (or live
  // beneath one) even when its resolved target is a normal directory.
  let cursor: string | undefined = output;
  while (cursor !== undefined) {
    try {
      const st = lstatSync(cursor, { throwIfNoEntry: false });
      if (st?.isSymbolicLink()) {
        const macSystemAlias = process.platform === "darwin" &&
          ["/var", "/tmp", "/etc"].includes(cursor) &&
          realpath(cursor) === `/private${cursor}`;
        if (!macSystemAlias) {
          throw new Error(`Refusing symlinked output ancestor: ${cursor}`);
        }
      }
    } catch {
      /* best effort */
    }
    const parent = dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }
}

/** Output directories the engine refuses to create a mirror tree inside. */
const FORBIDDEN_OUTPUT_DIR_SEGMENTS: ReadonlySet<string> = new Set([
  ".git",
  ".hg",
  ".svn",
  "node_modules",
]);

/**
 * Admission check for a caller-supplied output *directory* (CLI `--out-dir`,
 * MCP `out_dir`, the bundler's mirror). A mirror tree is a copy of the project,
 * so pointing it at a filesystem root, a VCS directory or a dependency
 * directory either corrupts the repository or sprays copies where nothing reads
 * them; and a path that is an existing file is a typo the caller should fix
 * rather than a directory to create.
 *
 * Segments are compared whole, so a project folder named
 * `my-node_modules-backup` stays a legitimate target (the same rule the esbuild
 * plugin applies to its `node_modules` check).
 */
export function assertSafeOutDir(directory: string): void {
  const resolved = resolve(directory);
  if (dirname(resolved) === resolved) {
    throw new Error(`Refusing a filesystem root as the output directory: ${resolved}`);
  }
  for (const segment of resolved.split(sep)) {
    if (FORBIDDEN_OUTPUT_DIR_SEGMENTS.has(segment.toLowerCase())) {
      throw new Error(`Refusing an output directory inside ${segment}: ${resolved}`);
    }
  }
  // Lexical segments lie: an in-tree junction `link -> /elsewhere/.git`
  // contains no forbidden segment lexically. Check the physical segments
  // too, and refuse symlinked existing ancestors (the discipline
  // assertSafeOutputPath already applies to file outputs), so a mirror
  // root cannot be smuggled into a VCS or dependency tree via a link.
  const physical = physicalPath(resolved);
  for (const segment of physical.split(sep)) {
    if (FORBIDDEN_OUTPUT_DIR_SEGMENTS.has(segment.toLowerCase())) {
      throw new Error(`Refusing an output directory inside ${segment}: ${resolved}`);
    }
  }
  for (let current = resolved; ; current = dirname(current)) {
    const state = lstatSync(current, { throwIfNoEntry: false });
    if (state?.isSymbolicLink()) {
      const macSystemAlias = process.platform === "darwin" &&
        ["/var", "/tmp", "/etc"].includes(current) &&
        realpath(current) === `/private${current}`;
      if (!macSystemAlias) {
        throw new Error(`Refusing an output directory with a symlinked ancestor: ${current}`);
      }
    }
    const parent = dirname(current);
    if (parent === current) break;
  }
  const state = lstatSync(resolved, { throwIfNoEntry: false });
  if (state && !state.isDirectory()) {
    throw new Error(`Refusing an output directory that is not a directory: ${resolved}`);
  }
}

/** Admission checks before any output is created. */
export function assertSafeOutputPath(
  input: string,
  output: string,
  directory: boolean,
  inPlace = false,
): void {
  const physicalInput = realpath(input);
  const physicalOutput = physicalPath(output);
  if (directory) {
    if (inPlace || containsPath(physicalInput, physicalOutput)) {
      throw new Error(
        "Directory output must be outside the input directory; in-place directory protection is not supported.",
      );
    }
    if (exists(output)) {
      throw new Error("Directory output must be a new path; existing outputs are not overwritten.");
    }
    assertNoSymlinkedOutputParents(input, output);
    return;
  }

  let sameFile = physicalInput === physicalOutput;
  if (!sameFile && exists(output)) {
    const source = statSync(input);
    const destination = statSync(output);
    sameFile = source.dev === destination.dev && source.ino === destination.ino;
  }
  if (sameFile && !inPlace) {
    throw new Error("Output refers to the input file; explicitly enable inPlace to overwrite it.");
  }
  // Always symlink-check the output's parents, including in-place overwrites:
  // an in-place target whose path is (or sits beneath) a symlink can redirect
  // the write to a sensitive file the caller did not intend to touch.
  assertNoSymlinkedOutputParents(input, output, inPlace);
}
