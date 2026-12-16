import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runCli } from "../src/cli.js";

const roots: string[] = [];

function projectWithArtifact(): string {
  const root = mkdtempSync(join(tmpdir(), "bla-dry-run-exit-"));
  roots.push(root);
  mkdirSync(join(root, "dist"), { recursive: true });
  writeFileSync(join(root, "dist", "app.js"), "export const answer = 42;\n", "utf8");
  writeFileSync(
    join(root, "package.json"),
    JSON.stringify({ name: "fixture", private: true, version: "0.0.0" }),
    "utf8",
  );
  return root;
}

afterEach(() => {
  while (roots.length > 0) {
    rmSync(roots.pop()!, { recursive: true, force: true });
  }
});

describe("CLI harden --dry-run exit code (nothing protected => non-zero)", () => {
  it("returns 2 when artifacts were discovered but nothing was written", async () => {
    const root = projectWithArtifact();
    const code = await runCli(["harden", root, "--dry-run", "--json"]);
    expect(code).toBe(2);
  });
});
