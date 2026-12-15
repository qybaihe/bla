import { describe, expect, it } from "vitest";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runCli } from "../src/cli.js";

// SF-01: `emit-headers --output` writes a file, so it must go through the same
// output admission as protect (symlinked ancestors and VCS/dependency trees
// refused) instead of writing anywhere the process can reach.
describe("emit-headers output admission", () => {
  it("refuses an output inside a .git tree", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-sf01-"));
    try {
      const out = join(dir, ".git", "evil.h");
      await expect(runCli(["emit-headers", "--lang", "c", "--output", out])).resolves.toBe(1);
      expect(existsSync(out)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("writes a header to an ordinary output path", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-sf01-"));
    try {
      const out = join(dir, "defense.h");
      await expect(runCli(["emit-headers", "--lang", "c", "--output", out])).resolves.toBe(0);
      expect(existsSync(out)).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
