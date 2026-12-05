import { describe, expect, it } from "vitest";
import { protectNativeBinary } from "../src/shields/formats/native.js";
import { buildPeFixture } from "./helpers/managed-pe.js";

describe("native PE shield and managed CLR assemblies", () => {
  it("refuses to inject a decoy section into a managed assembly", () => {
    const managed = buildPeFixture({ managed: true });

    expect(() => protectNativeBinary(managed, { intensity: "balanced" })).toThrow(
      /managed CLR|managed assembly/i,
    );
  });

  it("still protects a native PE image", () => {
    const native = buildPeFixture({ managed: false });

    const out = protectNativeBinary(native, { intensity: "balanced" });

    expect(out.buffer.length).toBeGreaterThanOrEqual(native.length);
  });
});
