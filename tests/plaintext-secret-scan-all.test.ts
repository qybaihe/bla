import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverAndLintPlaintextSecrets } from "../src/engine/plaintext-secret-lint.js";
import { scanPackagingGates } from "../src/engine/packaging-gates.js";

const tempDirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-plaintext-scan-"));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("plaintext-secret discovery scope", () => {
  it("skips non-entitlement filenames by default and covers them with scanAllFiles", () => {
    const dir = tempDir();
    mkdirSync(join(dir, "src"));
    const secretFile = join(dir, "src", "config.js");
    writeFileSync(
      secretFile,
      'const token = "7f3a9c2e1b8d4f6a0e5c9b7d3a1f8e6c";\nmodule.exports = { token };\n',
      "utf8",
    );

    const scoped = discoverAndLintPlaintextSecrets(dir);
    expect(scoped.some((r) => r.path.endsWith("config.js"))).toBe(false);

    const all = discoverAndLintPlaintextSecrets(dir, { scanAllFiles: true });
    const config = all.find((r) => r.path.endsWith("config.js"));
    expect(config).toBeDefined();
    expect(config!.shouldRefuseBankrupt).toBe(true);
  });

  it("threads the opt-in through the unified packaging-gate scan", () => {
    const dir = tempDir();
    mkdirSync(join(dir, "src"));
    writeFileSync(
      join(dir, "src", "config.js"),
      'const token = "7f3a9c2e1b8d4f6a0e5c9b7d3a1f8e6c";\nmodule.exports = { token };\n',
      "utf8",
    );

    const scoped = scanPackagingGates({
      directory: dir,
      intensity: "bankrupt",
      includeProtectTimeGates: false,
    });
    expect(scoped.findings.some((f) => f.gate === "plaintext-secret")).toBe(false);

    const all = scanPackagingGates({
      directory: dir,
      intensity: "bankrupt",
      includeProtectTimeGates: false,
      plaintextSecretScanAll: true,
    });
    expect(all.findings.some((f) => f.gate === "plaintext-secret")).toBe(true);
  });
});