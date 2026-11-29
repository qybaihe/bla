import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { encryptStrings } from "../src/engine/encrypt-strings.js";

const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-encrypt-walk-"));
  tempDirs.push(dir);
  return dir;
}

describe("encrypt-strings discovery bounds", () => {
  it("says when the target walk hit its file cap", () => {
    const dir = scratch();
    mkdirSync(join(dir, "ui"));
    for (let i = 0; i < 60; i++) {
      writeFileSync(
        join(dir, "ui", `panel-${String(i).padStart(2, "0")}.html`),
        `<html><body>panel ${i}</body></html>`,
        "utf8",
      );
    }

    const report = encryptStrings({ path: dir, seed: "walk-truncation" });

    expect(report.truncated).toBe(true);
  });

  it("does not claim truncation for a single file", () => {
    const dir = scratch();
    const path = join(dir, "panel.html");
    writeFileSync(path, "<html><body>panel</body></html>", "utf8");

    const report = encryptStrings({ path, seed: "walk-truncation" });

    expect(report.truncated).toBeUndefined();
  });
});