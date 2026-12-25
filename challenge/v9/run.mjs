#!/usr/bin/env node
/**
 * Run CrackMe v9 (Sovereign — BLA 3.0): gunzip core.wasm into a temp dir and invoke license.cjs.
 */
import { mkdtempSync, copyFileSync, writeFileSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";
import { spawnSync } from "node:child_process";

const root = dirname(fileURLToPath(import.meta.url));
const hardened = join(root, "hardened");
const dir = mkdtempSync(join(tmpdir(), "bla-crackme-v9-run-"));
let status = 1;
try {
  copyFileSync(join(hardened, "license.cjs"), join(dir, "license.cjs"));
  copyFileSync(join(hardened, "panel.html"), join(dir, "panel.html"));
  copyFileSync(join(hardened, "policy.py"), join(dir, "policy.py"));
  copyFileSync(join(hardened, "seal.json"), join(dir, "seal.json"));
  writeFileSync(join(dir, "core.wasm"), gunzipSync(readFileSync(join(hardened, "core.wasm.gz"))));
  const env = { ...process.env };
  delete env.NODE_OPTIONS;
  const r = spawnSync(process.execPath, [join(dir, "license.cjs"), ...process.argv.slice(2)], {
    env,
    stdio: "inherit",
  });
  status = r.status == null ? 1 : r.status;
} finally {
  // `process.exit()` inside the try skipped this cleanup and left the unpacked
  // hardened artifacts in the temp dir on every run. Exit after the finally.
  rmSync(dir, { recursive: true, force: true });
}
process.exit(status);
