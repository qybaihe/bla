/**
 * Run npm from the CrackMe build scripts without a shell.
 *
 * On Windows `execFileSync("npm.cmd", args, { shell: true })` hands Node's
 * concatenated arguments to cmd.exe unescaped, so a path containing `&`, `|`,
 * or quotes can inject commands. Invoking `npm-cli.js` through
 * `process.execPath` sidesteps `.cmd` shims and keeps every argument an opaque
 * argv entry (same approach as `runNpmPack` in `src/core/release-plan.ts`).
 */
import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";

const require = createRequire(import.meta.url);

export function resolveNpmCliPath() {
  const candidates = [];
  try {
    candidates.push(require.resolve("npm-cli.js"));
  } catch {
    // npm is not a project dependency; fall back to the layout next to node.
  }
  const nodeDir = dirname(process.execPath);
  candidates.push(join(nodeDir, "node_modules", "npm", "bin", "npm-cli.js"));
  candidates.push(join(dirname(nodeDir), "lib", "node_modules", "npm", "bin", "npm-cli.js"));
  for (const candidate of candidates) {
    if (candidate && existsSync(candidate)) return candidate;
  }
  return null;
}

export function npmInvocation(args) {
  const npmCli = resolveNpmCliPath();
  if (npmCli) {
    return { command: process.execPath, args: [npmCli, ...args] };
  }
  if (process.platform !== "win32") {
    // POSIX: `npm` is a shebang script and runs without a shell.
    return { command: "npm", args: [...args] };
  }
  throw new Error(
    "npm-cli.js not found next to the Node installation; refusing to run npm via shell:true (command injection risk). Reinstall Node.js so node_modules/npm is present.",
  );
}
