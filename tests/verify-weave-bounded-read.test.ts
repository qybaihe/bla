import { mkdtempSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { handleMcpRequest } from "../src/mcp/server.js";
import { verifyWeaveTarget } from "../src/shields/weave/weave-decoy.js";

/**
 * `verifyWeaveTarget` reads a candidate source whole into memory before it
 * decides anything. The directory walk caps the candidate count, but a single
 * oversized file — a generated bundle, a sparse fixture, a mistyped path — was
 * read in full. The plan builder already refuses a file above 512 KiB; the
 * verifier must apply the same ceiling and disclose that it skipped the file.
 */
describe("verify-weave bounded target read", () => {
  const dirs: string[] = [];
  const makeDir = (): string => {
    const dir = mkdtempSync(join(tmpdir(), "bla-weave-bounded-"));
    dirs.push(dir);
    return dir;
  };
  afterEach(() => {
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  it("does not read an oversized single-file target whole and reports it as skipped", async () => {
    const dir = makeDir();
    const big = join(dir, "huge.js");
    writeFileSync(big, "export function license() { return true; }\n");
    // Sparse file: no 512 MiB of bytes written, but its size is far past the cap.
    truncateSync(big, 512 * 1024 * 1024 + 1);

    const report = verifyWeaveTarget(big);

    expect(report.filesVerified).toBe(0);
    expect(report.overallPassed).toBe(false);
    expect(report.truncated).toBe(true);
    expect(report.summary).toMatch(/ceiling|too large|skipped/i);
    expect(report.summary).toContain("huge.js");

    const mcp = (await handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "bla_verify_weave", arguments: { path: big } },
    }))?.result as { isError?: boolean };
    expect(mcp.isError).toBe(true);
  });

  it("does not read an oversized directory candidate whole", () => {
    const dir = makeDir();
    const big = join(dir, "huge.js");
    writeFileSync(big, "export function license() { return true; }\n");
    truncateSync(big, 512 * 1024 * 1024 + 1);
    writeFileSync(join(dir, "small.js"), "export function license() { return true; }\n");

    const report = verifyWeaveTarget(dir);

    expect(report.truncated).toBe(true);
    // The small candidate is still verified; the oversized one is not read.
    expect(report.files.some((f) => f.relativePath === "small.js")).toBe(true);
    expect(report.files.some((f) => f.relativePath === "huge.js")).toBe(false);
    expect(report.summary).toContain("huge.js");

    for (const extra of ["second.js", "third.js"]) {
      const p = join(dir, extra);
      writeFileSync(p, "export function helper() { return 1; }\n");
      truncateSync(p, 512 * 1024 + 1);
    }
    const multi = verifyWeaveTarget(dir);
    expect(multi.summary).toContain("huge.js, second.js, third.js");
  });

  it("still verifies a normal source file", () => {
    const dir = makeDir();
    const ok = join(dir, "license.js");
    writeFileSync(ok, "export function license() { return true; }\n");

    const report = verifyWeaveTarget(ok);

    expect(report.filesVerified).toBe(1);
    expect(report.truncated).toBe(false);
  });
});
