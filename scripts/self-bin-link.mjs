import {
  existsSync,
  lstatSync,
  mkdirSync,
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
        // Never write through a pre-planted symlink at the shim path: the POSIX
        // branch below refuses non-own links for the same reason.
        let cmdState;
        try {
          cmdState = lstatSync(cmdPath);
        } catch {
          cmdState = undefined;
        }
        if (cmdState?.isSymbolicLink()) {
          warn(`link-self-bin: left ${cmdPath} alone (symlinked path, not this build's shim)`);
          continue;
        }
        if (existsSync(cmdPath) && readFileSync(cmdPath, "utf8") !== cmdShim) {
          warn(`link-self-bin: left ${cmdPath} alone (not this build's shim)`);
          continue;
        }
        writeFileSync(cmdPath, cmdShim, "utf8");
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
