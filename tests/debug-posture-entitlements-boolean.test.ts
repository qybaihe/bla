import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { inspectProductionDebugPosture } from "../src/core/debug-posture.js";

/**
 * A macOS entitlements plist is XML, and XML allows two spellings for a boolean
 * element: `<true/>` and `<true></true>`. Pretty-printed plists use the
 * expanded form routinely. The checker only matched the self-closing spelling,
 * so a release with an enabled `get-task-allow` entitlement was reported as
 * "entitlements are not enabled" — a false "clean" verdict on the exact
 * channel (LLDB/Frida attach, DYLD injection) the report exists to warn about.
 */

const roots: string[] = [];

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function plist(value: string): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>com.apple.security.get-task-allow</key>
  ${value}
</dict>
</plist>
`;
}

function postureFor(value: string): string | undefined {
  const root = mkdtempSync(join(tmpdir(), "bla-entitlements-"));
  roots.push(root);
  const entitlements = join(root, "entitlements.plist");
  writeFileSync(entitlements, plist(value), "utf8");
  const report = inspectProductionDebugPosture({
    targetDir: root,
    macosEntitlementsPath: entitlements,
  });
  return report.checks.find((c) => c.id === "macos-entitlements-debug-posture")?.status;
}

describe("macOS entitlements debug posture", () => {
  it("reports an enabled entitlement written as <true/>", () => {
    expect(postureFor("<true/>")).toBe("exposed");
  });

  it("reports an enabled entitlement written as <true></true>", () => {
    expect(postureFor("<true></true>")).toBe("exposed");
  });

  it("does not report a disabled entitlement as exposed", () => {
    expect(postureFor("<false/>")).toBe("not-observed");
    expect(postureFor("<false></false>")).toBe("not-observed");
  });
});
