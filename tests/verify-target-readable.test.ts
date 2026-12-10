import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { tryReadTargetBytes } from "../src/engine/verifier.js";

/**
 * The verifier read the target with a bare try/catch and folded a read failure
 * into `undefined`, which downstream reads as "no integrity binding present".
 * A target the verifier could not open must be reported as unreadable, not
 * silently treated as a readable file that simply lacks a binding.
 */

const scratch = mkdtempSync(join(tmpdir(), "bla-verify-target-"));
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

describe("verify target read honesty", () => {
  it("reads an ordinary file and reports it as readable", () => {
    const file = join(scratch, "app.js");
    writeFileSync(file, "export const x = 1;\n", "utf8");
    const res = tryReadTargetBytes(file);
    expect(res.unreadable).toBe(false);
    expect(res.bytes?.length).toBeGreaterThan(0);
  });

  it("reports a target it cannot open instead of returning empty bytes", () => {
    const dir = join(scratch, "a-directory");
    mkdirSync(dir, { recursive: true });
    const res = tryReadTargetBytes(dir);
    expect(res.unreadable).toBe(true);
    expect(res.bytes).toBeUndefined();
  });
});
