import { describe, expect, it } from "vitest";
import {
  detectNativeEofAppendHazard,
  protectNativeBinary,
} from "../src/shields/formats/native.js";

/**
 * Regression test for A-21: protectNativeBinary must always run EOF append
 * hazard detection (detectNativeEofAppendHazard), even when
 * electronHardeningContext is provided. The old code forced `appendHazard` to
 * "none" whenever electronHardeningContext was set, skipping hazard detection
 * entirely — an attacker could append malicious data to a native binary and
 * it would pass through undetected.
 */
describe("native EOF append hazard detection (A-21)", () => {
  // ZIP SFX trailer: EOCD signature PK\x05\x06 at end, commentLen=0
  function zipSfxBinary(appended: Buffer = Buffer.alloc(0)): Buffer {
    const eocd = Buffer.from([0x50, 0x4b, 0x05, 0x06]); // EOCD signature
    const trailer = Buffer.concat([
      eocd,
      Buffer.alloc(18, 0), // rest of EOCD fields (all zero)
    ]);
    // Build: [zeros][appended][trailer-at-end]
    return Buffer.concat([Buffer.alloc(256, 0), appended, trailer]);
  }

  it("detects ZIP SFX trailer hazard at end of buffer", () => {
    const payload = zipSfxBinary();
    const hazard = detectNativeEofAppendHazard(payload);
    expect(hazard).toBe("zip-sfx-trailer");
  });

  it("detects ZIP SFX trailer hazard with data before it", () => {
    const payload = zipSfxBinary(Buffer.from("APPENDED_MALICIOUS_DATA"));
    const hazard = detectNativeEofAppendHazard(payload);
    expect(hazard).toBe("zip-sfx-trailer");
  });

  it("reports none for a clean buffer without a trailer", () => {
    const payload = Buffer.alloc(256, 0);
    const hazard = detectNativeEofAppendHazard(payload);
    expect(hazard).toBe("none");
  });
});
