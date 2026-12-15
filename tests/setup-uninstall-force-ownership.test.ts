import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runSetup, runUninstall, resolveBundledSkillContent } from "../src/setup/setup.js";

// SF-08: --force may force removal of files BLA provably owns; it must never
// delete a user-modified skill, a never-owned skill that merely matches the
// bundled bytes, or support files whose content diverged from every record.
const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function fakeHome(): string {
  const home = mkdtempSync(join(tmpdir(), "bla-uninstall-force-"));
  roots.push(home);
  return home;
}

function skillPath(home: string): string {
  return join(home, ".cursor", "skills", "blind-llm-agents", "SKILL.md");
}

describe("uninstall --force ownership", () => {
  it("preserves a user-modified skill even with --force", () => {
    const home = fakeHome();
    expect(runSetup({ homeDir: home, clientIds: ["cursor"], yes: true }).status).toBe("applied");
    writeFileSync(skillPath(home), `${readFileSync(skillPath(home), "utf8")}\n<!-- mine -->\n`, "utf8");
    const res = runUninstall({ homeDir: home, clientIds: ["cursor"], force: true });
    expect(res.results[0]?.skillRemoved).toBe(false);
    expect(existsSync(skillPath(home))).toBe(true);
  });

  it("preserves a never-owned skill that merely matches bundled bytes", () => {
    const home = fakeHome();
    mkdirSync(join(home, ".cursor", "skills", "blind-llm-agents"), { recursive: true });
    writeFileSync(skillPath(home), resolveBundledSkillContent(), "utf8");
    const res = runUninstall({ homeDir: home, clientIds: ["cursor"] });
    expect(res.results[0]?.skillRemoved).toBe(false);
    expect(existsSync(skillPath(home))).toBe(true);
  });

  it("still removes a clean owned skill with --force", () => {
    const home = fakeHome();
    expect(runSetup({ homeDir: home, clientIds: ["cursor"], yes: true }).status).toBe("applied");
    const res = runUninstall({ homeDir: home, clientIds: ["cursor"], force: true });
    expect(res.results[0]?.skillRemoved).toBe(true);
    expect(existsSync(skillPath(home))).toBe(false);
  });
});
