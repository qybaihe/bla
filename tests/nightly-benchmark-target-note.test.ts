import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const read = (rel: string): string => readFileSync(join(ROOT, rel), "utf8");

/**
 * Entries in this log predate the 14 → 16 target benchmark expansion, so their
 * `benchmark 14/14` gate lines are correct for their date but read as a current
 * claim. Keep the header convention that says which suite each range reports.
 */
describe("nightly benchmark target note", () => {
  it("says in the header that old entries are the 14-target suite and the gate is 16 targets", () => {
    const header = read("NIGHTLY.md").split(/\r?\n/).slice(0, 6).join("\n");
    expect(header, "NIGHTLY.md header must name the 14-target legacy suite").toMatch(/14-target/);
    expect(header, "NIGHTLY.md header must name the current 16-target gate").toMatch(/16-target/);
  });
});
