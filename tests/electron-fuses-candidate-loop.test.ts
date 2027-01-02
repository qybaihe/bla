import { describe, expect, it } from "vitest";
import {
  ELECTRON_FUSE_NAMES,
  ELECTRON_FUSE_SENTINEL_BYTES,
  ELECTRON_FUSE_STATE,
  inspectElectronFusesBuffer,
} from "../src/shields/formats/electron-fuses.js";

const REAL_WIRE = [
  ELECTRON_FUSE_STATE.DISABLED,
  ELECTRON_FUSE_STATE.ENABLED,
  ELECTRON_FUSE_STATE.DISABLED,
  ELECTRON_FUSE_STATE.DISABLED,
  ELECTRON_FUSE_STATE.ENABLED,
  ELECTRON_FUSE_STATE.ENABLED,
  ELECTRON_FUSE_STATE.DISABLED,
  ELECTRON_FUSE_STATE.DISABLED,
] as const;

function fuseBlock(wire: readonly number[]): Buffer {
  return Buffer.concat([
    ELECTRON_FUSE_SENTINEL_BYTES,
    Buffer.from([1, wire.length, ...wire]),
  ]);
}

describe("electron fuse candidate loop keeps scanning after a junk candidate", () => {
  it("verifies the real fuse block when a trailing bare sentinel is truncated", () => {
    const bytes = Buffer.concat([fuseBlock(REAL_WIRE), ELECTRON_FUSE_SENTINEL_BYTES]);
    const result = inspectElectronFusesBuffer(bytes);
    expect(result.sentinelCount).toBe(2);
    expect(result.status).toBe("verified");
    expect(result.hardened).toBe(true);
    expect(Object.keys(result.fuses)).toHaveLength(ELECTRON_FUSE_NAMES.length);
  });

  it("verifies the real fuse block when a junk sentinel before it has an invalid wire byte", () => {
    const junk = Buffer.concat([
      ELECTRON_FUSE_SENTINEL_BYTES,
      Buffer.from([1, 8, 0x55]),
    ]);
    const bytes = Buffer.concat([junk, fuseBlock(REAL_WIRE)]);
    const result = inspectElectronFusesBuffer(bytes);
    expect(result.status).toBe("verified");
    expect(result.hardened).toBe(true);
  });
});
