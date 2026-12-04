import { describe, expect, it } from "vitest";
import {
  MAX_HARDEN_SUMMARY_BYTES,
  serializeHardenSummary,
} from "../src/engine/run-evidence.js";

describe("harden summary write-side cap", () => {
  it("serializes a small summary as indented JSON with a real byte count", () => {
    const result = serializeHardenSummary({
      schema: "bla-harden-summary/v2",
      runId: "bla-run-abc",
    });
    expect(result.json).not.toBeNull();
    expect(result.json).toContain('\n  "runId"');
    expect(result.bytes).toBe(Buffer.byteLength(result.json ?? "", "utf8"));
    expect(result.limit).toBe(MAX_HARDEN_SUMMARY_BYTES);
  });

  it("refuses to hand back a summary above the byte ceiling, mirroring the reader", () => {
    // One oversized field is enough to push the serialized summary past the cap.
    const result = serializeHardenSummary({
      written: ["x".repeat(MAX_HARDEN_SUMMARY_BYTES + 1)],
    });
    expect(result.json).toBeNull();
    expect(result.bytes).toBeGreaterThan(result.limit);
  });
});
