import { describe, expect, it } from "vitest";
import { protectAppleXmlPlist } from "../src/shields/formats/apple-plist.js";

// SF-21 (plist part): numeric character references must not decode to XML
// control characters (NUL, DEL, C0/C1) that corrupt downstream XML consumers.
// Valid references and named entities keep working.
function plistWithKey(keyInner: string): string {
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    "<plist><dict>",
    `<key>${keyInner}</key><string>v</string>`,
    "</dict></plist>",
  ].join("\n");
}

describe("plist XML entity guard", () => {
  it("refuses a NUL character reference in a key", () => {
    expect(() => protectAppleXmlPlist(plistWithKey("a&#0;b"))).toThrow(/control|entity|Invalid XML/i);
  });

  it("refuses a DEL character reference in a key", () => {
    expect(() => protectAppleXmlPlist(plistWithKey("a&#127;b"))).toThrow(/control|entity|Invalid XML/i);
  });

  it("accepts ordinary entities and text", () => {
    const out = protectAppleXmlPlist(plistWithKey("a&amp;b&#65;"));
    expect(out.xmlPlist).toContain("<key>a&amp;b&#65;</key>");
  });
});
