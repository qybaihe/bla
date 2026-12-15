import { describe, expect, it } from "vitest";
import { lintJsAesUnwrapSource } from "../src/engine/js-aes-unwrap-lint.js";

// SF-18 (regex part): computed member access (`crypto['createDecipheriv']`)
// is the same call and must be detected; the same words inside a comment
// are not a call and must not flag.
describe("js-aes computed access", () => {
  it("flags computed createDecipheriv access with key material", () => {
    const src = [
      'const crypto = require("node:crypto");',
      'const WRAP_KEY_HEX = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";',
      'const dec = crypto["createDecipheriv"]("aes-256-ctr", Buffer.from(WRAP_KEY_HEX, "hex"), iv);',
      "",
    ].join("\n");
    const report = lintJsAesUnwrapSource(src, { path: "computed.js" });
    expect(report.hasCreateCipherIv).toBe(true);
    expect(report.shouldRefuseBankrupt).toBe(true);
  });

  it("does not flag cipher words that only appear in a comment", () => {
    const src = "// never call crypto.createDecipheriv with WRAP_KEY material here\nconst x = 1;\n";
    const report = lintJsAesUnwrapSource(src, { path: "comment.js" });
    expect(report.hasCreateCipherIv).toBe(false);
    expect(report.shouldRefuseBankrupt).toBe(false);
  });
});
