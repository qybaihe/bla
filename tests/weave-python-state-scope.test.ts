import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyWeaveTarget } from "../src/shields/weave/weave-decoy.js";

const tempDirs: string[] = [];
function tempFile(name: string, content: string): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-py-state-"));
  tempDirs.push(dir);
  const path = join(dir, name);
  writeFileSync(path, content, "utf8");
  return path;
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function sharedStateCheck(path: string) {
  const file = verifyWeaveTarget(path).files[0]!;
  const check = file.checks.find((entry) => entry.id === "shared-state-mutation")!;
  return { file, check };
}

describe("python weave shared-state scoping", () => {
  it("does not count function-local containers as module shared state", () => {
    const path = tempFile(
      "locals.py",
      `def alpha():
    cache = {}
    cache["x"] = 1
    return cache

def beta():
    ledger = []
    ledger.append(2)
    return ledger
`,
    );
    const { file, check } = sharedStateCheck(path);
    expect(file.sharedStateVars).not.toContain("cache");
    expect(file.sharedStateVars).not.toContain("ledger");
    expect(check.passed).toBe(false);
  });

  it("still counts a module-level container touched by two defs", () => {
    const path = tempFile(
      "woven.py",
      `STATE = {}

def alpha():
    STATE["x"] = 1

def beta():
    return STATE.get("x")
`,
    );
    const { file, check } = sharedStateCheck(path);
    expect(file.sharedStateVars).toContain("STATE");
    expect(check.passed).toBe(true);
  });
});