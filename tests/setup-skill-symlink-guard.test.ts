import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runSetup } from "../src/setup/setup.js";

const dirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function canSymlink(): boolean {
  const probe = tempDir("bla-setup-symlink-probe-");
  try {
    symlinkSync(join(probe, "missing"), join(probe, "link"));
    return true;
  } catch {
    return false;
  }
}

describe("setup skill path safety", () => {
  it.skipIf(!canSymlink())("refuses a symlinked skill directory and writes nothing there", () => {
    const home = tempDir("bla-setup-home-");
    const outside = tempDir("bla-setup-outside-");
    mkdirSync(join(home, ".cursor", "skills"), { recursive: true });
    symlinkSync(
      outside,
      join(home, ".cursor", "skills", "blind-llm-agents"),
      process.platform === "win32" ? "junction" : "dir",
    );

    const result = runSetup({
      homeDir: home,
      clientIds: ["cursor"],
      yes: true,
      mcpCommand: "node",
      mcpArgs: ["x.js", "mcp"],
    });

    expect(result.status).toBe("error");
    expect(existsSync(join(outside, "SKILL.md"))).toBe(false);
    const action = result.actions.find((a) => a.clientId === "cursor");
    expect(action?.status).toBe("error");
    expect(action?.error ?? "").toMatch(/symlink or non-regular/i);
  });

  it.skipIf(!canSymlink())("refuses a symlinked SKILL.md instead of replacing or following it", () => {
    const home = tempDir("bla-setup-home-");
    const outside = tempDir("bla-setup-outside-");
    const victim = join(outside, "victim.md");
    writeFileSync(victim, "ORIGINAL", "utf8");
    const skillDir = join(home, ".cursor", "skills", "blind-llm-agents");
    mkdirSync(skillDir, { recursive: true });
    symlinkSync(victim, join(skillDir, "SKILL.md"));

    const result = runSetup({
      homeDir: home,
      clientIds: ["cursor"],
      yes: true,
      mcpCommand: "node",
      mcpArgs: ["x.js", "mcp"],
    });

    expect(result.status).toBe("error");
    expect(readFileSync(victim, "utf8")).toBe("ORIGINAL");
  });

  it("creates the skill with default mode, not a symlink's 0777 mode", () => {
    const home = tempDir("bla-setup-home-");
    const result = runSetup({
      homeDir: home,
      clientIds: ["cursor"],
      yes: true,
      mcpCommand: "node",
      mcpArgs: ["x.js", "mcp"],
    });

    expect(result.status).toBe("applied");
    const skillPath = join(home, ".cursor", "skills", "blind-llm-agents", "SKILL.md");
    expect(existsSync(skillPath)).toBe(true);
    expect(statSync(skillPath).mode & 0o777).toBe(0o666 & ~process.umask());
  });
});
