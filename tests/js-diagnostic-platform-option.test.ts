import { describe, expect, it } from "vitest";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";

describe("JS shield diagnostic platform option", () => {
  it("emits Windows diagnostics when diagnosticPlatform is windows", () => {
    const out = transformJavaScriptWithBlaShield("const value = 1;\n", {
      seed: "js-diag-win",
      intensity: "bankrupt",
      diagnosticPlatform: "windows",
    });
    expect(out.code).toContain("windbg.dbgeng-symsrv");
    expect(out.code).not.toContain("native-macos.lldb");
  });

  it("keeps the historical default catalog when the option is omitted", () => {
    const out = transformJavaScriptWithBlaShield("const value = 1;\n", {
      seed: "js-diag-default",
      intensity: "bankrupt",
    });
    expect(out.code).toContain("native-macos.lldb");
  });
});
