import { describe, expect, it } from "vitest";
import { parseElectronAsarIntegrityFromPlist } from "../src/shields/formats/electron-asar-integrity.js";

const HASH = "a".repeat(64);

function plistWith(key: string, algorithm: string): Buffer {
  const xml =
    `<?xml version="1.0" encoding="UTF-8"?>\n` +
    `<plist version="1.0"><dict>\n` +
    `<key>ElectronAsarIntegrity</key>\n` +
    `<dict>\n` +
    `<key>${key}</key>\n` +
    `<dict>\n` +
    `<key>algorithm</key><string>${algorithm}</string>\n` +
    `<key>hash</key><string>${HASH}</string>\n` +
    `</dict>\n` +
    `</dict>\n` +
    `</dict></plist>\n`;
  return Buffer.from(xml, "utf8");
}

/**
 * The XML plist branch had no try/catch (the binary branch does), and
 * `decodeXmlEntities` passed any decimal/hex numeric reference straight to
 * `String.fromCodePoint`, which throws RangeError above 0x10FFFF. A malformed
 * Info.plist therefore crashed the Electron ASAR-integrity inspection instead
 * of being reported as unparseable.
 */
describe("electron ASAR integrity XML entity decoding", () => {
  it("does not throw on an out-of-range decimal character reference", () => {
    const bytes = plistWith("Resources/app.asar", "&#1114112;");
    expect(() => parseElectronAsarIntegrityFromPlist(bytes)).not.toThrow();
    const entries = parseElectronAsarIntegrityFromPlist(bytes);
    expect(entries?.get("Resources/app.asar")?.algorithm).toBe("\uFFFD");
  });

  it("does not throw on an out-of-range hex character reference", () => {
    const bytes = plistWith("Resources/app.asar", "&#x110000;");
    expect(() => parseElectronAsarIntegrityFromPlist(bytes)).not.toThrow();
    const entries = parseElectronAsarIntegrityFromPlist(bytes);
    expect(entries?.get("Resources/app.asar")?.algorithm).toBe("\uFFFD");
  });

  it("keeps valid numeric character references working", () => {
    const bytes = plistWith("Resources/app.asar", "SHA256&#x20;");
    const entries = parseElectronAsarIntegrityFromPlist(bytes);
    expect(entries?.get("Resources/app.asar")?.algorithm).toBe("SHA256 ");
  });
});
