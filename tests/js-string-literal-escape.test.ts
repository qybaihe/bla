import { describe, expect, it } from "vitest";
import { jsStringLiteral } from "../src/core/js-string-literal.js";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";

describe("HTML-safe JS string literal serialization", () => {
  it("escapes '<' and Unicode line separators", () => {
    const out = jsStringLiteral("a</script>\u2028\u2029b");
    expect(out).toContain("\\u003c/script>");
    expect(out).toContain("\\u2028");
    expect(out).toContain("\\u2029");
    expect(out).not.toContain("<");
    expect(out).not.toContain("\u2028");
    expect(out).not.toContain("\u2029");
  });

  it("serializes structured values without raw HTML closers", () => {
    const out = jsStringLiteral({ text: "</script><script>alert(1)</script>" }, 2);
    expect(out).toContain("\\u003c/script>");
    expect(out).not.toContain("</script>");
    expect(JSON.parse(out)).toEqual({ text: "</script><script>alert(1)</script>" });
  });

  it("escapes observed Electron IPC channels in the injected mirage", () => {
    const channel = "a</script><script>alert(1)</script>";
    const source = [
      'const { ipcMain, ipcRenderer } = require("electron");',
      `ipcMain.handle(${JSON.stringify(channel)}, () => null);`,
      `ipcRenderer.invoke(${JSON.stringify(channel)});`,
      "",
    ].join("\n");
    const out = transformJavaScriptWithBlaShield(source, {
      seed: "f6-escape",
      intensity: "balanced",
    });
    expect(out.code).toContain("\\u003c/script>");
    expect(out.code).not.toContain(`_ipcMain?.handle(${JSON.stringify(channel)}`);
  });
});
