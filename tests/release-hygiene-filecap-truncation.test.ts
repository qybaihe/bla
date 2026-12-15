import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverAndLintReleaseHygiene } from "../src/engine/release-hygiene-lint.js";

/**
 * The hygiene walk caps accepted candidates at 4096 (`maxFiles`). `walk.ts`
 * reports that cap only through `onTruncated` — `onError` covers depth and
 * read failures (see the sibling depth test). Without the callback a tree
 * with more than 4096 candidates silently drops the tail: a leaked `.env`
 * sorting last is never linted and the report still reads clean.
 */

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("release-hygiene discovery reports the file-count cap", () => {
  it("names the truncation instead of silently dropping candidates past the cap", () => {
    const root = tempDir("bla-hygiene-filecap-");
    // 4096 inert candidates fill the budget exactly; the sorted-last `.env`
    // is the 4097th acceptable file the walk cannot keep.
    for (let i = 0; i < 4096; i++) {
      writeFileSync(join(root, `a-${String(i).padStart(4, "0")}.pem`), "not-a-key\n");
    }
    writeFileSync(join(root, "zz-secret.env"), "API_TOKEN=super-secret-value\n");
    // Name it as a dotenv candidate via a `.env` filename that sorts last.
    rmSync(join(root, "zz-secret.env"));
    writeFileSync(join(root, "zzz-.env"), "API_TOKEN=super-secret-value\n");
    mkdirSync(join(root, "sub"), { recursive: true });
    writeFileSync(join(root, "sub", ".env"), "API_TOKEN=super-secret-value\n");

    const reports = discoverAndLintReleaseHygiene(root);
    const kinds = reports.flatMap((r) => r.findings).map((f) => f.kind);

    expect(kinds).toContain("release-hygiene-scan-truncated");
  });

  it("does not claim truncation when the tree fits the budget exactly", () => {
    const root = tempDir("bla-hygiene-exact-");
    for (let i = 0; i < 16; i++) {
      writeFileSync(join(root, `b-${String(i).padStart(2, "0")}.pem`), "not-a-key\n");
    }
    writeFileSync(join(root, "dist.env"), "API_TOKEN=super-secret-value\n");

    const reports = discoverAndLintReleaseHygiene(root);
    const kinds = reports.flatMap((r) => r.findings).map((f) => f.kind);

    expect(kinds).not.toContain("release-hygiene-scan-truncated");
  });
});
