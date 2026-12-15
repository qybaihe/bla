import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverAndLintPlaintextSecrets } from "../src/engine/plaintext-secret-lint.js";

// RF-03 (discovery part): a secret hiding in an ordinary filename
// (`src/config.js`) must be found by default discovery. The narrow
// entitlement-only walk remains available via scanAllFiles:false.
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function project(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-rf03-"));
  dirs.push(dir);
  mkdirSync(join(dir, "src"), { recursive: true });
  writeFileSync(
    join(dir, "src", "config.js"),
    'export const API_KEY = "sk-live-1234567890abcdef1234567890abcdef";\n',
    "utf8",
  );
  return dir;
}

describe("plaintext-secret discovery default", () => {
  it("finds secrets in ordinary filenames by default", () => {
    const dir = project();
    const reports = discoverAndLintPlaintextSecrets(dir);
    expect(reports.length).toBeGreaterThan(0);
    expect(reports.some((r) => r.path.endsWith("config.js"))).toBe(true);
  });

  it("still honours the narrow walk when scanAllFiles is false", () => {
    const dir = project();
    const reports = discoverAndLintPlaintextSecrets(dir, { scanAllFiles: false });
    expect(reports.some((r) => r.path.endsWith("config.js"))).toBe(false);
  });
});
