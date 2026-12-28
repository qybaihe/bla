import { describe, expect, it } from "vitest";
import { protectApplePlistBuffer, protectAppleXmlPlist } from "../src/shields/formats/apple-plist.js";

/**
 * When the XML plist root is not a `<dict>`, `protectAppleXmlPlist` reports
 * `protectionSkipped` — but it had already rewritten the DOCTYPE and expanded
 * an internal subset, so the returned bytes were mutated for a plist the
 * report claims it skipped. The binary skip path returns the input verbatim.
 */
const ARRAY_PLIST = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<array>
  <string>a</string>
</array>
</plist>
`;

describe("skipped XML plist stays byte-exact", () => {
  it("returns the input unchanged when the root is not a <dict>", () => {
    const raw = Buffer.from(ARRAY_PLIST, "utf8");
    const res = protectApplePlistBuffer(raw, { intensity: "balanced", seed: "plist-skip" });
    expect(res.protectionSkipped).toMatch(/root element is not a <dict>/i);
    expect(res.buffer.equals(raw)).toBe(true);
  });

  it("does not rewrite DOCTYPE or expand entities on a skipped plist", () => {
    const xml = ARRAY_PLIST;
    const out = protectAppleXmlPlist(xml, { seed: "plist-skip-xml" });
    expect(out.protectionSkipped).toMatch(/root element is not a <dict>/i);
    expect(out.xmlPlist).toBe(xml);
  });

  it("still hardens a dict-root plist", () => {
    const dictPlist = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>com.example.app</string>
</dict>
</plist>
`;
    const out = protectAppleXmlPlist(dictPlist, { seed: "plist-dict-ok" });
    expect(out.protectionSkipped).toBeUndefined();
    expect(out.decoyEnclaveEntitlementsAdded).toBeGreaterThan(0);
  });
});
