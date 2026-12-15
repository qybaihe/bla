import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runSetup, runUninstall } from "../src/setup/setup.js";

/**
 * The install manifest is the only record that says "BLA wrote this skill
 * file". Uninstall dropped that record before it decided whether the skill
 * file could be removed, so a skill the user had edited was preserved on disk
 * while the ownership record disappeared. The next `setup`/`doctor` then saw a
 * skill it could not prove it owned, and a second uninstall could no longer
 * clean it up either.
 */

const roots: string[] = [];

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function fakeHome(): string {
  const home = mkdtempSync(join(tmpdir(), "bla-uninstall-ownership-"));
  roots.push(home);
  return home;
}

function manifestPath(home: string): string {
  return join(home, ".bla", "install-manifest.json");
}

function skillPath(home: string): string {
  return join(home, ".cursor", "skills", "blind-llm-agents", "SKILL.md");
}

function manifestClients(home: string): string[] {
  if (!existsSync(manifestPath(home))) return [];
  const manifest = JSON.parse(readFileSync(manifestPath(home), "utf8")) as {
    clients: Record<string, unknown>;
  };
  return Object.keys(manifest.clients ?? {});
}

describe("uninstall keeps the ownership record when it keeps the skill file", () => {
  it("keeps the manifest record when a modified skill file is preserved", () => {
    const home = fakeHome();
    expect(runSetup({ homeDir: home, clientIds: ["cursor"], yes: true }).status).toBe("applied");
    expect(manifestClients(home)).toContain("cursor");

    writeFileSync(skillPath(home), `${readFileSync(skillPath(home), "utf8")}\n<!-- edited -->\n`, "utf8");

    const uninstall = runUninstall({ homeDir: home, clientIds: ["cursor"] });
    expect(uninstall.results[0]?.status).toBe("conflict");
    expect(uninstall.results[0]?.skillRemoved).toBe(false);
    expect(existsSync(skillPath(home))).toBe(true);
    expect(manifestClients(home)).toContain("cursor");
  });

  it("drops the manifest record after a clean uninstall", () => {
    const home = fakeHome();
    expect(runSetup({ homeDir: home, clientIds: ["cursor"], yes: true }).status).toBe("applied");

    const uninstall = runUninstall({ homeDir: home, clientIds: ["cursor"] });
    expect(uninstall.results[0]?.status).toBe("removed");
    expect(uninstall.results[0]?.skillRemoved).toBe(true);
    expect(existsSync(skillPath(home))).toBe(false);
    expect(manifestClients(home)).not.toContain("cursor");
  });
});
