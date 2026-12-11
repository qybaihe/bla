import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { detectArtifactFormat } from "../src/core/detector.js";

const roots: string[] = [];
function fixture(name = "entry.js", body = "console.log('x');"): string {
  const root = mkdtempSync(join(tmpdir(), "bla-detect-"));
  roots.push(root);
  const file = join(root, name);
  writeFileSync(file, body);
  return file;
}
afterEach(() => {
  for (const root of roots.splice(0)) {
    try {
      chmodSync(join(root, "entry.js"), 0o600);
    } catch {
      // permission bits are not enforced on this platform
    }
    rmSync(root, { recursive: true, force: true });
  }
});

it("still classifies a readable file", () => {
  expect(detectArtifactFormat(fixture())).toBe("javascript");
});

it("reports a missing path as unknown", () => {
  expect(detectArtifactFormat(join(tmpdir(), "bla-missing-" + Date.now() + ".js"))).toBe("unknown");
});

// A chmod-000 file is only unreadable where the permission bit is enforced;
// Windows ACLs and root ignore it, so the case is skipped there.
it.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
  "reports an unreadable file as unknown instead of throwing",
  () => {
    const file = fixture();
    chmodSync(file, 0o000);
    expect(detectArtifactFormat(file)).toBe("unknown");
  },
);