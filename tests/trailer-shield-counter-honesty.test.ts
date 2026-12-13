import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";
import { protectDotnetManagedBuffer } from "../src/shields/formats/dotnet-managed.js";
import { protectIl2cppMetadataBuffer } from "../src/shields/formats/mobile-game.js";
import { buildPeFixture } from "./helpers/managed-pe.js";

/**
 * `.NET` and IL2CPP shields are trailer-only: they append fabricated
 * NUL-joined text after the image and never touch a PE section table or the
 * CLR metadata heaps. The report must say that: no "section patched", and a
 * decoy count that is the number of members the shield actually emitted, not a
 * per-format literal.
 */
it("reports .NET decoy members and no patched section for a trailer-only shield", () => {
  const dir = mkdtempSync(join(tmpdir(), "bla-dotnet-counter-"));
  try {
    const input = join(dir, "app.dll");
    writeFileSync(input, buildPeFixture({ managed: true }));
    const seed = "counter-audit";
    const shield = protectDotnetManagedBuffer(buildPeFixture({ managed: true }), {
      intensity: "balanced",
      seed,
    });
    const result = protectTarget({
      inputPath: input,
      outputPath: join(dir, "out.dll"),
      intensity: "balanced",
      seed,
    });

    expect(result.metrics.binarySectionsPatched).toBe(0);
    expect(result.metrics.decoyFunctionsInjected).toBe(shield.decoyMembersEmitted);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("reports IL2CPP decoy entries and no patched section for a trailer-only shield", () => {
  const dir = mkdtempSync(join(tmpdir(), "bla-il2cpp-counter-"));
  try {
    const metadata = Buffer.alloc(512, 0);
    metadata.writeUInt32LE(0xfab11baf, 0);
    const input = join(dir, "global-metadata.dat");
    writeFileSync(input, metadata);
    const seed = "counter-audit";
    const shield = protectIl2cppMetadataBuffer(metadata, { intensity: "balanced", seed });
    const result = protectTarget({
      inputPath: input,
      outputPath: join(dir, "out.dat"),
      intensity: "balanced",
      seed,
    });

    expect(result.metrics.binarySectionsPatched).toBe(0);
    expect(result.metrics.decoyFunctionsInjected).toBe(shield.decoyEntriesEmitted);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});