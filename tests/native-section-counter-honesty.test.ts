import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";
import { buildPeFixture } from "./helpers/managed-pe.js";

/**
 * A native image whose optional-section injection declines still gets a decoy
 * trailer. No header, section table or program header is written in that case,
 * so the report must not claim a patched section.
 */
it("reports no patched section for a native image that only received a trailer", () => {
  const dir = mkdtempSync(join(tmpdir(), "bla-native-counter-"));
  try {
    const input = join(dir, "app.exe");
    writeFileSync(input, buildPeFixture({ managed: false }));
    const result = protectTarget({
      inputPath: input,
      outputPath: join(dir, "out.exe"),
      intensity: "balanced",
      seed: "native-counter",
    });

    expect(result.metrics.binarySectionsPatched).toBe(0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});