import { describe, expect, it } from "vitest";
import { pythonSiblingDeclaresSidecar } from "../src/engine/verifier.js";

/**
 * The verifier reads a Python sibling's `_sc_sidecars_<8hex>` list to decide
 * whether this artifact is bound. The list is repository-controlled text parsed
 * with `JSON.parse`; its length must be bounded before use, and a malformed list
 * must read as "no binding" rather than throwing during verification.
 */

const MARKER = "# integrity binding mismatch\n";
function sibling(items: readonly string[]): string {
  return `${MARKER}_sc_sidecars_deadbeef = [${items.map((s) => JSON.stringify(s)).join(", ")}]\n`;
}

describe("verify Python sibling sidecar list is bounded", () => {
  it("detects a binding of the target in a small list", () => {
    expect(pythonSiblingDeclaresSidecar(sibling(["a.js", "app.js"]), "app.js")).toBe(true);
  });

  it("ignores an oversized list instead of trusting every entry", () => {
    const items = Array.from({ length: 5000 }, (_, i) => `f${i}.js`);
    items.push("app.js");
    expect(pythonSiblingDeclaresSidecar(sibling(items), "app.js")).toBe(false);
  });

  it("ignores a sibling without the marker or with a malformed list", () => {
    expect(pythonSiblingDeclaresSidecar(`_sc_sidecars_deadbeef = ["app.js"]\n`, "app.js")).toBe(
      false,
    );
    expect(
      pythonSiblingDeclaresSidecar(`${MARKER}_sc_sidecars_deadbeef = [not json]\n`, "app.js"),
    ).toBe(false);
  });
});
