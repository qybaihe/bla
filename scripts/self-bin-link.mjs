import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readlinkSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";

export const SELF_BIN_RELATIVE_TARGET = join("..", "..", "dist", "cli.js");

/** The `.cmd` shim BLA writes for its own bins on Windows. */
export function selfBinCmdShim() {
  return `@ECHO off\r\nnode "%~dp0\\..\\..\\dist\\cli.js" %*\r\n`;
}

/**
 * Link this checkout's bins into `node_modules/.bin` without ever replacing a
 * binary another package owns — on POSIX the existing symlink must point at our
 * build, and on Windows an existing `.cmd` must be our own shim.
 */
export function linkSelfBins({
  root,
  binDir,
  cliPath,
  platform = process.platform,
  binNames,
  warn = console.warn,
}) {
  if (!existsSync(join(root, "node_modules")) || !existsSync(cliPath)) return 0;
  mkdirSync(binDir, { recursive: true });
  const cmdShim = selfBinCmdShim();
  let linked = 0;
  for (const name of binNames) {
    const link = join(binDir, name);
    try {
      if (platform === "win32") {
        const cmdPath = `${link}.cmd`;
        let cmdState;
        try {
          cmdState = lstatSync(cmdPath);
        } catch (err) {
          if (err?.code !== "ENOENT") throw err;
          cmdState = undefined;
        }
        if (cmdState !== undefined) {
          if (cmdState.isSymbolicLink()) {
            warn(`link-self-bin: left ${cmdPath} alone (symlinked path, not this build's shim)`);
            continue;
          }
          if (!cmdState.isFile()) {
            warn(`link-self-bin: left ${cmdPath} alone (not this build's shim)`);
            continue;
          }
          let fd;
          try {
            fd = openSync(cmdPath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
          } catch {
            warn(`link-self-bin: left ${cmdPath} alone (not this build's shim)`);
            continue;
          }
          try {
            const stats = fstatSync(fd);
            if (
              !stats.isFile() ||
              stats.dev !== cmdState.dev ||
              stats.ino !== cmdState.ino ||
              readFileSync(fd, "utf8") !== cmdShim
            ) {
              warn(`link-self-bin: left ${cmdPath} alone (not this build's shim)`);
              continue;
            }
          } finally {
            closeSync(fd);
          }
          linked += 1;
          continue;
        }
        try {
          writeFileSync(cmdPath, cmdShim, { encoding: "utf8", flag: "wx" });
        } catch (err) {
          if (err?.code === "EEXIST") {
            warn(`link-self-bin: left ${cmdPath} alone (not this build's shim)`);
            continue;
          }
          throw err;
        }
        linked += 1;
        continue;
      }
      let existing;
      try {
        existing = lstatSync(link);
      } catch {
        existing = undefined;
      }
      if (existing !== undefined) {
        // Only ever replace our own link — never another package's binary.
        if (!existing.isSymbolicLink() || readlinkSync(link) !== SELF_BIN_RELATIVE_TARGET) {
          warn(`link-self-bin: left ${link} alone (not a link to this build)`);
          continue;
        }
        rmSync(link, { force: true });
      }
      symlinkSync(SELF_BIN_RELATIVE_TARGET, link);
      linked += 1;
    } catch (err) {
      warn(
        `link-self-bin: could not link ${name}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }
  return linked;
}
