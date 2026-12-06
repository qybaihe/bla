import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// The output registry is content-addressed (<size>/<sha256>) across every path.
// Give each test worker its own state root so one suite registering a fixture
// never hides an identical fixture in a concurrently running suite. Child CLI
// processes spawned by this worker inherit the same isolated root.
const stateDir = mkdtempSync(join(tmpdir(), "bla-vitest-worker-state-"));
process.env.BLA_STATE_DIR = stateDir;
process.on("exit", () => {
  rmSync(stateDir, { recursive: true, force: true });
});
