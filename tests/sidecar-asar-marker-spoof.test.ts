import { describe, expect, it } from "vitest";
import {
  ASAR_SIDECAR_MAIN_JS_MARKER,
  generateSidecarAsarMainJsPreamble,
  prependAsarMainJsPreamble,
} from "../src/shields/runtime/sidecar-loaders/asar.js";
import { hasAsarSidecarRuntimePreamble } from "../src/shields/runtime/sidecar-loaders/asar.js";

describe("ASAR sidecar runtime preamble detection", () => {
  it("rejects the marker when it only appears in a comment or string literal", () => {
    const spoof = [
      `// ${ASAR_SIDECAR_MAIN_JS_MARKER}`,
      `const label = "${ASAR_SIDECAR_MAIN_JS_MARKER}";`,
      "module.exports = { label };",
      "",
    ].join("\n");
    expect(hasAsarSidecarRuntimePreamble(spoof)).toBe(false);

    const preamble = generateSidecarAsarMainJsPreamble({
      entryPath: "app.asar",
      mainRelativePath: "main.js",
      sidecarPaths: ["enclave/bridge.js"],
      expectedHex: "a".repeat(64),
    }).preamble;
    const prepended = prependAsarMainJsPreamble(spoof, preamble);
    expect(prepended).toContain(`var ${ASAR_SIDECAR_MAIN_JS_MARKER} = 0;`);
    expect(hasAsarSidecarRuntimePreamble(prepended)).toBe(true);
    expect(prependAsarMainJsPreamble(prepended, preamble)).toBe(prepended);
  });

  it("accepts a real generated preamble and rejects a partial assignment spoof", () => {
    const preamble = generateSidecarAsarMainJsPreamble({
      entryPath: "app.asar",
      mainRelativePath: "main.js",
      sidecarPaths: ["enclave/bridge.js"],
      expectedHex: "b".repeat(64),
    }).preamble;
    expect(hasAsarSidecarRuntimePreamble(preamble)).toBe(true);
    expect(
      hasAsarSidecarRuntimePreamble(`var ${ASAR_SIDECAR_MAIN_JS_MARKER} = 0; console.log(1);`),
    ).toBe(false);
  });
});
