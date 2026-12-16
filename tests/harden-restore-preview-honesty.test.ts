import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runCli } from "../src/cli.js";
import { hardenProject, restoreHardenedProject } from "../src/engine/harden.js";

/**
 * `bla harden --restore --dry-run` is the preview of an `--apply` rollback. It
 * skipped a promoted file it could not inspect and still printed the planned
 * result, while the real restore fails on the same file. A preview that hides a
 * failure the real run will hit is worse than no preview.
 */

const MAIN = "'use strict';\nmodule.exports = { run: () => 1 };\n";

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function appliedProject(): { root: string; artifact: string } {
  const root = tempDir("bla-restore-preview-");
  mkdirSync(join(root, "dist"), { recursive: true });
  writeFileSync(
    join(root, "package.json"),
    JSON.stringify({ name: "restore-preview", version: "1.0.0", main: "dist/main.cjs" }),
  );
  const artifact = join(root, "dist", "main.cjs");
  writeFileSync(artifact, MAIN);
  const report = hardenProject({
    directory: root,
    apply: true,
    intensity: "balanced",
    seed: "restore-preview-seed",
  });
  expect(report.apply?.status).toBe("applied");
  return { root, artifact };
}

async function captureCli(argv: string[]): Promise<{ json: unknown; exit: number }> {
  const lines: string[] = [];
  const spy = vi.spyOn(console, "log").mockImplementation((...args: unknown[]) => {
    lines.push(args.map(String).join(" "));
  });
  let exit = -1;
  try {
    exit = await runCli(argv);
  } finally {
    spy.mockRestore();
  }
  return { json: JSON.parse(lines.join("\n")), exit };
}

describe("harden --restore --dry-run names a file it cannot inspect", () => {
  it("reports the failure instead of a clean preview", async () => {
    const { root, artifact } = appliedProject();
    // The promoted artifact is no longer a regular file, so its bytes cannot be
    // hashed. The real restore fails here; the preview must say so too.
    rmSync(artifact);
    mkdirSync(artifact);

    const { json, exit } = await captureCli(["harden", root, "--restore", "--dry-run", "--json"]);
    const preview = json as { status?: string; reason?: string; unreadable?: string[] };

    expect(preview.status).toBe("failed");
    expect(preview.reason).toMatch(/main\.cjs/);
    expect(preview.unreadable?.some((entry) => entry.includes("main.cjs"))).toBe(true);
    expect(exit).toBe(2);
  });

  it("keeps a clean preview clean", async () => {
    const { root } = appliedProject();

    const { json, exit } = await captureCli(["harden", root, "--restore", "--dry-run", "--json"]);
    const preview = json as { status?: string; unreadable?: string[] };

    expect(preview.status).toBe("planned");
    expect(preview.unreadable).toBeUndefined();
    expect(exit).toBe(0);
  });

  it("agrees with the real restore on the same tree", async () => {
    const { root, artifact } = appliedProject();
    rmSync(artifact);
    mkdirSync(artifact);

    const real = restoreHardenedProject(root);
    expect(real.status).toBe("failed");
  });

  it("reports backupsKept on dry-run when a promoted file changed since apply", async () => {
    const { root, artifact } = appliedProject();
    const license = join(root, "dist", "license.cjs");
    writeFileSync(license, "'use strict';\nmodule.exports = { verify: () => true };\n");
    const applied = hardenProject({
      directory: root,
      apply: true,
      intensity: "balanced",
      seed: "restore-preview-seed",
    });
    expect(applied.apply?.status).toBe("applied");
    writeFileSync(artifact, "'use strict';\nmodule.exports = { run: () => 2 };\n");

    const { json, exit } = await captureCli(["harden", root, "--restore", "--dry-run", "--json"]);
    const preview = json as {
      status?: string;
      restored?: string[];
      skippedModified?: string[];
      backupsKept?: boolean;
    };
    expect(exit).toBe(0);
    expect(preview.status).toBe("planned");
    expect(preview.restored).toEqual(["dist/license.cjs"]);
    expect(preview.skippedModified).toEqual(["dist/main.cjs"]);
    expect(preview.backupsKept).toBe(true);

    const real = restoreHardenedProject(root);
    expect(real.status).toBe("restored");
    expect(real.restored).toEqual(preview.restored);
    expect(real.skippedModified).toEqual(preview.skippedModified);
    expect(real.backupsKept).toBe(true);

    const second = await captureCli(["harden", root, "--restore", "--dry-run", "--json"]);
    const secondPreview = second.json as { status?: string; backupsKept?: boolean };
    expect(second.exit).toBe(0);
    expect(secondPreview.status).toBe("nothing-to-restore");
    expect(secondPreview.backupsKept).toBe(true);

    const secondReal = restoreHardenedProject(root);
    expect(secondReal.status).toBe("nothing-to-restore");
    expect(secondReal.backupsKept).toBe(true);
  });
});