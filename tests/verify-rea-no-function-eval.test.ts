import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// SF-23: the REA drift harness must never evaluate source text dynamically.
// It extracts numeric initializers only, via a bounded arithmetic evaluator.
const root = join(dirname(fileURLToPath(import.meta.url)), "..");

describe("verify-rea-constants evaluator", () => {
  it("contains no Function constructor evaluation", () => {
    const source = readFileSync(join(root, "scripts", "verify-rea-constants.mjs"), "utf8");
    expect(source).not.toContain("new Function");
    expect(source).not.toContain("no-new-func");
    expect(source).toMatch(/evalNumericExpr/);
  });
});
