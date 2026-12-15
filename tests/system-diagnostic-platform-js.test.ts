import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { generateCounterReaDeceptionSuite } from "../src/shields/deception/index.js";

/**
 * The JS deception suite called `generateSystemDiagnosticDecoy(prng,
 * intensity)` with no platform option, so every JS artifact — including
 * Windows/Linux ones — shipped the macOS-first DEFAULT_CATALOG (lldb /
 * Xcode / Swift entries). Platform plumbing already exists in the
 * generator and in format-payloads; the suite must forward it. Omitting
 * the option must keep today's default catalog exactly.
 */

describe("deception suite forwards diagnostic platform", () => {
  it("windows platform yields windows diagnostics, not the macOS-first default", () => {
    const suite = generateCounterReaDeceptionSuite(new SeededPrng("diag-win"), "bankrupt", {
      diagnosticPlatform: "windows",
    });
    const subsystems = suite.systemDiagnostics.diagnosticsInjected.map((d) => d.subsystem);
    expect(subsystems.length).toBeGreaterThan(0);
    expect(subsystems.some((s) => s.includes("windows") || s.includes("win"))).toBe(true);
    expect(subsystems).not.toContain("native-macos.lldb");
  });

  it("omitted platform keeps the historical default catalog", () => {
    const suite = generateCounterReaDeceptionSuite(new SeededPrng("diag-def"), "bankrupt");
    expect(suite.systemDiagnostics.diagnosticsInjected[0]?.subsystem).toBe("native-macos.lldb");
  });
});
