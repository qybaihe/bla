import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runSetup, runUninstall } from "../src/setup/setup.js";

const homes: string[] = [];

function fakeHome(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-uninstall-confinement-"));
  homes.push(dir);
  return dir;
}

afterEach(() => {
  for (const home of homes.splice(0)) {
    rmSync(home, { recursive: true, force: true });
  }
});

describe("uninstall only deletes what it owns inside the skill directory", () => {
  it("refuses a manifest key that resolves outside the skill directory", () => {
    const home = fakeHome();
    expect(runSetup({ homeDir: home, clientIds: ["cursor"], yes: true }).status).toBe("applied");

    const skillDirectory = join(home, ".cursor", "skills", "blind-llm-agents");
    const skillEntry = join(skillDirectory, "SKILL.md");
    expect(existsSync(skillEntry)).toBe(true);

    // A poisoned manifest: one key escapes the skill directory.
    const victim = join(home, "victim.txt");
    writeFileSync(victim, "must survive an uninstall", "utf8");
    const manifestPath = join(home, ".bla", "install-manifest.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as {
      clients: Record<string, { writtenSkillFiles?: Record<string, string> }>;
    };
    manifest.clients.cursor!.writtenSkillFiles = {
      ...(manifest.clients.cursor!.writtenSkillFiles ?? {}),
      "../../../victim.txt": "0".repeat(64),
    };
    writeFileSync(manifestPath, JSON.stringify(manifest), "utf8");

    runUninstall({ homeDir: home, clientIds: ["cursor"], force: true });

    expect(existsSync(victim)).toBe(true);
    // Positive control: the confinement did not stop the normal cleanup.
    expect(existsSync(skillEntry)).toBe(false);
  });
});
