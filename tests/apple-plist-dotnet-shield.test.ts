import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { protectTarget } from "../src/engine/protector.js";
import { protectApplePlistBuffer, protectAppleXmlPlist } from "../src/shields/formats/apple-plist.js";
import { planDotnetManagedBudgetExhaustion } from "../src/shields/formats/dotnet-managed.js";

describe("Apple PropertyList & .NET Managed Metadata Shields", () => {
  it("adds XML plist dictionary entries with the standard DOCTYPE", () => {
    const raw = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>MyApp</string>
</dict>
</plist>`;
    const res = protectAppleXmlPlist(raw, { seed: "plist-seed" });
    expect(res.triggersInternalSubsetBudgetAbort).toBe(false);
    expect(res.xmlPlist).toContain("<!DOCTYPE plist");
    expect(res.xmlPlist).not.toContain("[]>");
    expect(res.xmlPlist).toContain("BLAEnclaveAttestationAuthority");
  });

  it("expands safe internal text entities and normalizes the DOCTYPE without claiming a budget abort", () => {
    const raw = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd" [
  <!ENTITY appname "MyApp">
]>
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>&appname;</string>
</dict>
</plist>`;
    const res = protectAppleXmlPlist(raw, { seed: "plist-entity" });
    expect(res.triggersInternalSubsetBudgetAbort).toBe(false);
    expect(res.protectionSkipped).toBeUndefined();
    expect(res.xmlPlist).toContain("<string>MyApp</string>");
    expect(res.xmlPlist).not.toContain("<!ENTITY");
    expect(res.xmlPlist).not.toContain("&appname;");
    expect(res.xmlPlist).toContain(
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    );
    expect(res.xmlPlist).toContain("BLAEnclaveAttestationAuthority");
  });

  it("expands nested internal entities in text only and passes macOS plutil lint", () => {
    const raw = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd" [
  <!-- bundle display entities -->
  <!ENTITY vendor "Acme &amp; Co">
  <!ENTITY appname "&vendor; &#x50;ro">
  <!ENTITY channel "[beta] > stable">
]>
<plist version="1.0">
<dict>
  <!-- keep &appname; literal inside comments -->
  <key>CFBundleName</key>
  <string>&appname;</string>
  <key>Channel</key>
  <string>&channel;</string>
  <key>Note</key>
  <string><![CDATA[&appname;]]></string>
</dict>
</plist>`;
    const out = protectApplePlistBuffer(Buffer.from(raw, "utf8"), { seed: "plist-nested-entity" });
    const xml = out.buffer.toString("utf8");
    expect(out.protectionSkipped).toBeUndefined();
    expect(out.triggersBudgetAbort).toBe(false);
    expect(xml).toContain("<string>Acme &amp; Co &#x50;ro</string>");
    expect(xml).toContain("<string>[beta] > stable</string>");
    expect(xml).toContain("<!-- keep &appname; literal inside comments -->");
    expect(xml).toContain("<![CDATA[&appname;]]>");

    if (process.platform === "darwin" && spawnSync("plutil", ["-help"]).status === 0) {
      const dir = mkdtempSync(join(tmpdir(), "bla-plist-entity-lint-"));
      try {
        const file = join(dir, "Info.plist");
        writeFileSync(file, out.buffer);
        const lint = spawnSync("plutil", ["-lint", file], { encoding: "utf8" });
        expect(lint.status, lint.stdout + lint.stderr).toBe(0);
        const name = spawnSync("plutil", ["-extract", "CFBundleName", "raw", file], { encoding: "utf8" });
        expect(name.stdout.trim()).toBe("Acme & Co Pro");
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it("does not mistake [ inside a quoted DOCTYPE identifier for an internal subset", () => {
    const raw = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist SYSTEM "http://example.com/DTDs/[v1]/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>BracketDtd</string>
</dict>
</plist>`;
    const res = protectAppleXmlPlist(raw, { seed: "plist-quoted-bracket" });
    expect(res.triggersInternalSubsetBudgetAbort).toBe(false);
    expect(res.protectionSkipped).toBeUndefined();
    expect(res.xmlPlist).toContain(
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    );
    expect(res.xmlPlist).toContain("BLAEnclaveAttestationAuthority");
  });

  it("refuses external, parameter, recursive, attribute, and expansion-bomb entity subsets byte-exact", () => {
    const bombRows = [
      `<!ENTITY e0 "${"x".repeat(1000)}">`,
      ...Array.from(
        { length: 4 },
        (_, i) => `<!ENTITY e${i + 1} "${`&e${i};`.repeat(10)}">`,
      ),
    ].join("\n  ");
    const cases = [
      '<!ENTITY ext SYSTEM "file:///etc/passwd">',
      '<!ENTITY ext PUBLIC "-//Acme//DTD X//EN" "http://example.com/x.dtd">',
      '<!ENTITY % pe "<!ENTITY injected \'bad\'>">',
      '<!ENTITY a "&b;"><!ENTITY b "&a;">',
      '<!ENTITY attr "1.0"><!ENTITY other "unused"><plist-attr-marker>',
      bombRows,
    ];
    for (const subset of cases) {
      const isAttr = subset.includes("<plist-attr-marker>");
      const cleaned = subset.replace("<plist-attr-marker>", "");
      const rootOpen = isAttr ? '<plist version="&attr;">' : '<plist version="1.0">';
      const valueRef = subset.includes("&e0;") ? "&e4;" : isAttr ? "&other;" : "&ext;";
      const raw = `\uFEFF<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist [\n  ${cleaned}\n]>\n${rootOpen}\n<dict><key>k</key><string>${valueRef}</string></dict>\n</plist>\n`;
      const input = Buffer.from(raw, "utf8");
      const out = protectApplePlistBuffer(input, { seed: "plist-entity-refuse" });
      expect(out.protectionSkipped).toMatch(/DOCTYPE|entit(?:y|ies)|expansion/i);
      expect(out.triggersBudgetAbort).toBe(false);
      expect(out.decoyEnclaveEntitlementsAdded).toBe(0);
      expect(out.buffer.equals(input)).toBe(true);
    }

    const dir = mkdtempSync(join(tmpdir(), "bla-plist-entity-skip-"));
    try {
      const raw = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist [<!ENTITY ext SYSTEM "file:///etc/passwd">]>
<plist version="1.0"><dict><key>k</key><string>&ext;</string></dict></plist>`;
      const inputPath = join(dir, "input.plist");
      const outputPath = join(dir, "out.plist");
      writeFileSync(inputPath, raw);
      const res = protectTarget({ inputPath, outputPath, intensity: "balanced", seed: "plist-ext-skip" });
      expect(res.protectionSkipped).toMatch(/external/i);
      expect(res.metrics.decoyFunctionsInjected).toBe(0);
      expect(res.metrics.binarySectionsPatched).toBe(0);
      expect(res.counteredReaVectors).not.toContain("apple-plist-budget");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reports zero managed-metadata charge for a text-only overlay", () => {
    const plan = planDotnetManagedBudgetExhaustion(
      new SeededPrng("dotnet-seed"),
      "bankrupt",
    );
    expect(plan.decoyPInvokeImports).toHaveLength(16);
    expect(plan.decoyNamespaceCount).toBe(0);
    expect(plan.estimatedReaStringChargeBytes).toBe(0);
    expect(plan.estimatedReaRowChargeBytes).toBe(0);
    expect(plan.totalReaRepresentationChargeBytes).toBe(0);
  });
});
