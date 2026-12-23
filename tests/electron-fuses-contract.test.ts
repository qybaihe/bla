import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import {
  ELECTRON_FUSE_NAMES,
  ELECTRON_FUSE_SENTINEL_BYTES,
  ELECTRON_FUSE_STATE,
  buildDecoyElectronFuseSentinels,
  hardenAndOverflowElectronFuses,
  inspectElectronFusesBuffer,
} from "../src/shields/formats/electron-fuses.js";

/**
 * Contract for the Electron fuse reader and the in-place hardening helper:
 * a real V1 fuse wire has to be read (and hardened) exactly, and the decoy
 * sentinel overflow must never be mistaken for a real fuse block.
 */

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

function fuseBlock(wire: readonly number[], version = 1): Buffer {
  return Buffer.concat([
    ELECTRON_FUSE_SENTINEL_BYTES,
    Buffer.from([version, wire.length, ...wire]),
  ]);
}

describe("the Electron fuse reader", () => {
  it("reports an absent sentinel as absent", () => {
    const result = inspectElectronFusesBuffer(Buffer.from("not an electron binary"));
    expect(result.status).toBe("absent");
    expect(result.sentinelCount).toBe(0);
    expect(result.hardened).toBe(false);
  });

  it("reads a verified V1 fuse wire into the named fuse states", () => {
    const result = inspectElectronFusesBuffer(fuseBlock(REAL_WIRE));
    expect(result.status).toBe("verified");
    expect(result.fuseVersion).toBe(1);
    expect(result.fuseWireLength).toBe(REAL_WIRE.length);
    expect(result.runAsNodeEnabled).toBe(false);
    expect(result.nodeOptionsEnabled).toBe(false);
    expect(result.nodeCliInspectEnabled).toBe(false);
    expect(result.asarIntegrityEnforced).toBe(true);
    expect(result.onlyLoadFromAsarEnforced).toBe(true);
    expect(result.hardened).toBe(true);
    expect(Object.keys(result.fuses)).toHaveLength(Math.min(REAL_WIRE.length, ELECTRON_FUSE_NAMES.length));
    expect(result.fuses.RunAsNode).toBe("disabled");
    expect(result.fuses.EnableCookieEncryption).toBe("enabled");
  });

  it("refuses a truncated fuse wire instead of reading past the buffer", () => {
    const truncated = Buffer.concat([
      ELECTRON_FUSE_SENTINEL_BYTES,
      Buffer.from([1, 8, ELECTRON_FUSE_STATE.DISABLED]),
    ]);
    const result = inspectElectronFusesBuffer(truncated);
    expect(result.status).toBe("unsupported");
    expect(result.hardened).toBe(false);
  });

  it("does not report hardened when fuse 6 or 7 is still enabled", () => {
    const withFuse6 = [...REAL_WIRE];
    withFuse6[6] = ELECTRON_FUSE_STATE.ENABLED;
    const result6 = inspectElectronFusesBuffer(fuseBlock(withFuse6));
    expect(result6.status).toBe("verified");
    expect(result6.fuses.LoadBrowserProcessSpecificV8Snapshot).toBe("enabled");
    expect(result6.hardened).toBe(false);

    const withFuse7 = [...REAL_WIRE];
    withFuse7[7] = ELECTRON_FUSE_STATE.ENABLED;
    const result7 = inspectElectronFusesBuffer(fuseBlock(withFuse7));
    expect(result7.status).toBe("verified");
    expect(result7.fuses.GrantFileProtocolExtraPrivileges).toBe("enabled");
    expect(result7.hardened).toBe(false);
  });

  it("does not mistake the decoy sentinel overflow for a real fuse block", () => {
    const decoys = buildDecoyElectronFuseSentinels(new SeededPrng("decoys"), 34);
    const result = inspectElectronFusesBuffer(decoys);
    expect(result.sentinelCount).toBe(34);
    expect(result.exceedsReaSentinelLimit).toBe(true);
    expect(result.status).not.toBe("verified");
  });
});

describe("the in-place Electron fuse hardening helper", () => {
  it("disables the dangerous fuses and reports the decoy overflow", () => {
    const unsafe = [
      ELECTRON_FUSE_STATE.ENABLED,
      ELECTRON_FUSE_STATE.DISABLED,
      ELECTRON_FUSE_STATE.ENABLED,
      ELECTRON_FUSE_STATE.ENABLED,
      ELECTRON_FUSE_STATE.DISABLED,
      ELECTRON_FUSE_STATE.DISABLED,
      ELECTRON_FUSE_STATE.DISABLED,
      ELECTRON_FUSE_STATE.DISABLED,
    ] as const;
    const bytes = fuseBlock(unsafe);
    const result = hardenAndOverflowElectronFuses(bytes, new SeededPrng("harden-fuses"));

    expect(result.patchedInPlaceCount).toBe(1);
    expect(result.decoySentinelsInjected).toBe(34);
    expect(result.decoySentinelsBuffer.length).toBeGreaterThan(0);

    const hardened = inspectElectronFusesBuffer(bytes);
    expect(hardened.status).toBe("verified");
    expect(hardened.runAsNodeEnabled).toBe(false);
    expect(hardened.nodeOptionsEnabled).toBe(false);
    expect(hardened.nodeCliInspectEnabled).toBe(false);
    expect(hardened.asarIntegrityEnforced).toBe(true);
    expect(hardened.onlyLoadFromAsarEnforced).toBe(true);
    expect(hardened.fuses.LoadBrowserProcessSpecificV8Snapshot).toBe("disabled");
    expect(hardened.fuses.GrantFileProtocolExtraPrivileges).toBe("disabled");
    expect(hardened.hardened).toBe(true);
  });

  it("leaves a buffer without a real fuse wire untouched", () => {
    const bytes = Buffer.from("no fuses here");
    const result = hardenAndOverflowElectronFuses(bytes, new SeededPrng("no-fuses"));
    expect(result.patchedInPlaceCount).toBe(0);
    expect(result.decoySentinelsInjected).toBe(34);
  });
});
