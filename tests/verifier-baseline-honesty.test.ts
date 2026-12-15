import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyTarget } from "../src/engine/verifier.js";
import { protectTarget } from "../src/engine/protector.js";

// RF-04 (verifier part): without an original there is no measured baseline,
// so a large absolute token estimate alone must never pass check 5. With an
// original, real amplification still passes.
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function dir(): string {
  const d = mkdtempSync(join(tmpdir(), "bla-sf05base-"));
  dirs.push(d);
  return d;
}

describe("verifier token-amplification baseline honesty", () => {
  it("does not pass check 5 on absolute size alone without an original", () => {
    const d = dir();
    const src = join(d, "app.js");
    // Large-ish source whose protected form estimates well above 80k tokens.
    writeFileSync(src, `export const data = "${"x".repeat(400_000)}";\n`, "utf8");
    const protectedPath = join(d, "app.protected.js");
    protectTarget({ inputPath: src, outputPath: protectedPath, intensity: "balanced", seed: "base-seed" });
    const noOriginal = verifyTarget(protectedPath);
    const check5 = noOriginal.checks.find((c) => c.id === "token-bankruptcy-amplification")!;
    expect(check5.baselineSource).toBe("assumed");
    expect(check5.passed).toBe(false);
  });

  it("passes check 5 with a measured original when amplification is real", () => {
    const d = dir();
    const src = join(d, "app.js");
    writeFileSync(src, `export const data = "${"x".repeat(400_000)}";\n`, "utf8");
    const protectedPath = join(d, "app.protected.js");
    protectTarget({ inputPath: src, outputPath: protectedPath, intensity: "bankrupt", seed: "base-seed" });
    const measured = verifyTarget(protectedPath, src);
    const check5 = measured.checks.find((c) => c.id === "token-bankruptcy-amplification")!;
    expect(check5.baselineSource).toBe("measured");
    expect(check5.passed).toBe(true);
  });
});
