import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  auditApplyState,
  HARDEN_APPLY_STATE_SCHEMA,
  resolveApplyStateDirectory,
} from "../src/engine/harden-apply.js";

const dirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const sha256 = (text: string): string =>
  createHash("sha256").update(text, "utf8").digest("hex");

function fixture() {
  const project = join(tempDir("bla-audit-project-"), "app");
  mkdirSync(join(project, "dist"), { recursive: true });
  const stateRoot = tempDir("bla-audit-state-");
  const stateDir = resolveApplyStateDirectory(project, stateRoot);
  mkdirSync(join(stateDir, "originals", "dist"), { recursive: true });
  const original = "module.exports = 1;\n";
  const hardened = "HARDENED\r\n";
  writeFileSync(join(stateDir, "originals", "dist", "main.cjs"), original, "utf8");
  writeFileSync(
    join(stateDir, "apply-state.json"),
    JSON.stringify({
      schema: HARDEN_APPLY_STATE_SCHEMA,
      projectDirectory: project,
      runId: "run-1",
      appliedAtIso: new Date().toISOString(),
      files: [
        {
          relativePath: "dist/main.cjs",
          originalSha256: sha256(original),
          hardenedSha256: sha256(hardened),
        },
      ],
    }),
    "utf8",
  );
  return { project, stateDir };
}

describe("auditApplyState backup audit", () => {
  it("reports clean when every stored original matches its recorded digest", () => {
    const { project, stateDir } = fixture();
    const audit = auditApplyState(project, stateDir);
    expect(audit.status).toBe("clean");
    expect(audit.issues).toEqual([]);
    expect(audit.checked).toHaveLength(1);
    expect(audit.checked[0]?.ok).toBe(true);
  });

  it("reports damage when a backup digest no longer matches", () => {
    const { project, stateDir } = fixture();
    writeFileSync(join(stateDir, "originals", "dist", "main.cjs"), "CORRUPTED\n", "utf8");
    const audit = auditApplyState(project, stateDir);
    expect(audit.status).toBe("damaged");
    expect(audit.checked[0]?.ok).toBe(false);
    expect(audit.issues.join("\n")).toMatch(/mismatch/i);
  });

  it("reports missing state without creating anything", () => {
    const project = tempDir("bla-audit-missing-project-");
    const stateRoot = tempDir("bla-audit-missing-state-");
    const audit = auditApplyState(project, resolveApplyStateDirectory(project, stateRoot));
    expect(audit.status).toBe("missing");
    expect(audit.checked).toEqual([]);
  });
});
