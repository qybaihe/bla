#!/usr/bin/env node
/**
 * Give the built CLI its executable bit on POSIX.
 *
 * `dist/cli.js` is launched directly by the `bin` shims, so it needs the
 * executable bit there. The build used to call `chmod +x` for this, which is
 * not a Windows command: a default Git for Windows install puts only
 * `<Git>\cmd` on `PATH` (`chmod.exe` lives in `<Git>\usr\bin`), so `npm run
 * build` — and therefore `npm test`, whose `pretest` runs the build — failed
 * with "'chmod' is not recognized" on such a machine, before
 * `scripts/link-self-bin.mjs` ever ran. Windows has no executable bit, so the
 * correct behaviour there is to do nothing.
 */
import { chmodSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

if (process.platform !== "win32") {
  const cliPath = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");
  chmodSync(cliPath, 0o755);
}
