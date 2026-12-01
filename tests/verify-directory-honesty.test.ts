import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { defendTarget } from "../src/engine/defender.js";

const roots: string[] = [];

function makeRoot(): string {
  const root = mkdtempSync(join(tmpdir(), "bla-dir-honesty-"));
  roots.push(root);
  return root;
}

afterEach(() => {
  for (const root of roots.splice(0)) {
    rmSync(root, { recursive: true, force: true });
  }
});

describe("directory defend keeps format honesty caps", () => {
  it("applies the self-seal cap when a protected directory contains a JS artifact", () => {
    const root = makeRoot();
    const input = join(root, "app");
    mkdirSync(join(input, "dist"), { recursive: true });
    writeFileSync(
      join(input, "dist", "app.js"),
      'function double(x) { return x * 2; }\nconsole.log(double(21));\n',
      "utf8",
    );

    const report = defendTarget({
      inputPath: input,
      outputPath: join(root, "shielded"),
      intensity: "balanced",
    });

    expect(report.verification.defenseScoreGaps?.map((gap) => gap.id)).toContain(
      "self-seal-not-enabled",
    );
    expect(report.verification.defenseScore).toBeLessThanOrEqual(92);
    expect(report.verification.defenseScoreRaw).toBeGreaterThanOrEqual(
      report.verification.defenseScore,
    );
  }, 120_000);

  it("uses the generic invariant for a protected directory without JavaScript", () => {
    const root = makeRoot();
    const input = join(root, "python-app");
    mkdirSync(input, { recursive: true });
    writeFileSync(
      join(input, "main.py"),
      "def answer():\n    return 42\n",
      "utf8",
    );

    const report = defendTarget({
      inputPath: input,
      outputPath: join(root, "shielded-python"),
      intensity: "balanced",
      seed: "python-directory-verification",
    });

    expect(report.overallSuccess).toBe(true);
    expect(report.verification.checks.some((check) => check.id === "ipc-and-route-shield")).toBe(false);
    expect(report.verification.checks.find((check) => check.id === "binary-container-shield")?.passed).toBe(true);
  }, 120_000);
});