import { describe, expect, it } from "vitest";
import { protectPythonSource } from "../src/shields/formats/python.js";

/**
 * `stringsEncoded` is documented as "customer plain string literals XOR-encoded".
 * A run that borders an f-string / bytes token must stay plaintext, so it must
 * not be counted — the report has to describe what the artifact actually carries.
 */
describe("python stringsEncoded honesty", () => {
  it("counts only the literals the encoder actually rewrites", () => {
    const source = 'X = 1\nA = f"{X}" "glue"\nB = "actually-encoded-secret"\n';
    const report = protectPythonSource(source, {
      seed: "python-count-1",
      intensity: "maximum",
    });
    expect(report.stringsEncoded).toBe(1);
  });

  it("omits the field when no literal is encoded", () => {
    const report = protectPythonSource('X = 1\nA = f"{X}" "glue"\n', {
      seed: "python-count-2",
      intensity: "maximum",
    });
    expect(report.stringsEncoded).toBeUndefined();
  });
});