import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { auditTarget } from "../src/engine/auditor.js";
import { generateAndroidDexXrefCounter } from "../src/shields/formats/android-dex-xref.js";
import {
  inspectAndroidDex,
  protectAndroidDexBuffer,
  protectIl2cppMetadataBuffer,
} from "../src/shields/formats/mobile-game.js";

/**
 * The DEX/IL2CPP trailer used to open with a fixed, greppable marker
 * (`[BLA-DEX-SHIELD-V1]` / `[BLA-IL2CPP-SHIELD]`). A static REA-class agent
 * keys on that literal and drops every injected decoy in one pass, while BLA's
 * own recognition is structural (decoy class descriptors / tarpit literal
 * count). These tests pin the de-blinded contract: no fixed marker in the
 * output, protection still recognized.
 */
it("hardened DEX carries no fixed shield marker and stays structurally recognized", () => {
  const original = generateAndroidDexXrefCounter(new SeededPrng("marker-dex"), "stealth").dexBuffer;
  const protected_ = protectAndroidDexBuffer(original, { intensity: "bankrupt", seed: "marker-dex" });
  const latin = protected_.buffer.toString("latin1");

  expect(latin).not.toContain("BLA-DEX-SHIELD");
  expect(inspectAndroidDex(protected_.buffer).blaProtected).toBe(true);
});

it("hardened IL2CPP metadata carries no fixed shield marker and still audits as protected", () => {
  const dir = mkdtempSync(join(tmpdir(), "bla-il2cpp-marker-"));
  try {
    const metadata = Buffer.alloc(512, 0);
    metadata.writeUInt32LE(0xfab11baf, 0);
    const protected_ = protectIl2cppMetadataBuffer(metadata, { intensity: "bankrupt", seed: "marker-il2cpp" });
    const latin = protected_.buffer.toString("latin1");

    expect(latin).not.toContain("BLA-IL2CPP-SHIELD");
    const target = join(dir, "global-metadata.dat");
    writeFileSync(target, protected_.buffer);
    expect(auditTarget(target).protectionStatus).toBe("BLA_PROTECTED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
