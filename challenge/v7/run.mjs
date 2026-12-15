#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyRunnerSeal } from "../../scripts/crackme/seal-verify.mjs";

const root = dirname(fileURLToPath(import.meta.url));
const hardened = join(root, "hardened");
const cli = join(hardened, "cli", "meridian.cjs");
// SF-11: verify every committed module against SEAL.json before spawning.
verifyRunnerSeal(root, {
  "cli/meridian.cjs": cli,
  "core/expr.cjs": join(hardened, "core", "expr.cjs"),
  "core/units.cjs": join(hardened, "core", "units.cjs"),
  "core/stats.cjs": join(hardened, "core", "stats.cjs"),
  "core/license.cjs": join(hardened, "core", "license.cjs"),
  "data/catalog.json": join(hardened, "data", "catalog.json"),
});
const env = { ...process.env };
delete env.NODE_OPTIONS;
const r = spawnSync(process.execPath, [cli, ...process.argv.slice(2)], {
  env,
  stdio: "inherit",
});
process.exit(r.status == null ? 1 : r.status);
