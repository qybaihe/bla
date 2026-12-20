import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from "node:fs";

export type BoundedRegularFileRead =
  | { readonly kind: "missing" }
  | { readonly kind: "not-regular"; readonly detail: string }
  | { readonly kind: "too-large"; readonly bytes: number }
  | { readonly kind: "ok"; readonly bytes: Buffer };

/**
 * Reads a path that must be a regular file no larger than `ceiling`, through one
 * descriptor.
 *
 * A `statSync` size check is not a guard: it follows a final-component symlink,
 * and a FIFO reports size 0, so a FIFO passed the ceiling and then blocked the
 * whole-file read forever. `lstat` refuses a link, FIFO, device or directory
 * before anything is read, `O_NOFOLLOW | O_NONBLOCK` closes the swap after that
 * check, the descriptor's `dev`/`ino` must still match the `lstat` that passed
 * it (a regular file swapped in after the check is refused), and the
 * descriptor's own `fstat` is the size that is enforced.
 */
export function readBoundedRegularFile(
  path: string,
  ceiling: number,
): BoundedRegularFileRead {
  let linkStats;
  try {
    linkStats = lstatSync(path);
  } catch {
    return { kind: "missing" };
  }
  if (!linkStats.isFile()) {
    return {
      kind: "not-regular",
      detail: "path is not a regular file; a link, FIFO, device or directory is never read through",
    };
  }
  const fd = openSync(
    path,
    constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
  );
  try {
    const stats = fstatSync(fd);
    if (!stats.isFile()) {
      return {
        kind: "not-regular",
        detail: "path changed to a non-regular file while it was being opened",
      };
    }
    if (stats.dev !== linkStats.dev || stats.ino !== linkStats.ino) {
      return {
        kind: "not-regular",
        detail: "path changed to a different file while it was being opened",
      };
    }
    if (stats.size > ceiling) return { kind: "too-large", bytes: stats.size };
    // Read exactly the size `fstat` reported. `readFileSync(fd)` reads to EOF, so
    // a file that grows between that check and the read would return more bytes
    // than the ceiling this function promises to enforce. A file that shrinks
    // yields a short buffer instead of throwing.
    const bytes = Buffer.allocUnsafe(stats.size);
    let read = 0;
    while (read < stats.size) {
      const chunk = readSync(fd, bytes, read, stats.size - read, read);
      if (chunk <= 0) break;
      read += chunk;
    }
    return { kind: "ok", bytes: read === stats.size ? bytes : bytes.subarray(0, read) };
  } finally {
    closeSync(fd);
  }
}
