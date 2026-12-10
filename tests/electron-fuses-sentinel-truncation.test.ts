import { describe, expect, it } from "vitest";
import {
  ELECTRON_FUSE_SENTINEL_BYTES,
  inspectElectronFusesBuffer,
} from "../src/shields/formats/electron-fuses.js";

/**
 * The sentinel scan stopped at 128 entries and reported that count as if it
 * were the whole inventory, so a buffer holding thousands of sentinels looked
 * like it had exactly 128. The count is a lower bound once the scan is cut off,
 * and the report must say so.
 */

/** `count` sentinels separated by `gap` bytes of filler. */
function bufferWithSentinels(count: number, gap = 40): Buffer {
  const stride = ELECTRON_FUSE_SENTINEL_BYTES.length + gap;
  const buf = Buffer.alloc(count * stride);
  for (let i = 0; i < count; i++) {
    ELECTRON_FUSE_SENTINEL_BYTES.copy(buf, i * stride);
  }
  return buf;
}

describe("electron fuse sentinel count honesty", () => {
  it("reports an exact count and no truncation when every sentinel fits", () => {
    const result = inspectElectronFusesBuffer(bufferWithSentinels(3));
    expect(result.sentinelCount).toBe(3);
    expect(result.sentinelCountTruncated).toBe(false);
  });

  it("flags the count as a lower bound when the scan hit its cap", () => {
    const result = inspectElectronFusesBuffer(bufferWithSentinels(200));
    expect(result.sentinelCount).toBe(128);
    expect(result.sentinelCountTruncated).toBe(true);
  });

  it("treats exactly 128 sentinels as a complete count", () => {
    const result = inspectElectronFusesBuffer(bufferWithSentinels(128));
    expect(result.sentinelCount).toBe(128);
    expect(result.sentinelCountTruncated).toBe(false);
    expect(result.exceedsReaSentinelLimit).toBe(true);
  });
});
