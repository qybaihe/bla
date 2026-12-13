import { mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// The output registry is content-addressed (<size>/<sha256>) across every path.
// Give each test worker its own state root so one suite registering a fixture
// never hides an identical fixture in a concurrently running suite. Child CLI
// processes spawned by this worker inherit the same isolated root.
// All temporary/cache output stays inside the project under target/tmp so
// nothing lands in the system temp dir on low-RAM devices.
const projectRoot = resolve(fileURLToPath(import.meta.url), "..");
const tmpRoot = join(projectRoot, "target", "tmp");
mkdirSync(tmpRoot, { recursive: true });
const stateDir = mkdtempSync(join(tmpRoot, "bla-vitest-worker-state-"));
process.env.BLA_STATE_DIR = stateDir;
process.on("exit", () => {
  rmSync(stateDir, { recursive: true, force: true });
});
