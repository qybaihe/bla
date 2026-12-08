import { describe, expect, it } from "vitest";
import { BLA_MCP_TOOLS } from "../src/mcp/server.js";

function tool(name: string) {
  const found = BLA_MCP_TOOLS.find((entry) => entry.name === name);
  expect(found, `${name} is registered`).toBeDefined();
  return found!;
}

/** Tools whose schema can point the server at an external REA checkout to run. */
function harnessTools() {
  return BLA_MCP_TOOLS.filter(
    (entry) =>
      "execute" in entry.inputSchema.properties ||
      "rea_root" in entry.inputSchema.properties,
  );
}

describe("MCP tool annotations", () => {
  it("does not advertise the external red-team harness as idempotent", () => {
    expect(tool("bla_redteam_report").annotations).toMatchObject({
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
    });
  });

  it("marks every mutating tool that can run an external harness as non-idempotent", () => {
    const found = harnessTools();
    expect(found.map((entry) => entry.name).sort()).toEqual([
      "bla_rea_drift",
      "bla_redteam_report",
    ]);

    for (const entry of found) {
      // A read-only probe is repeatable by definition; a tool that runs the
      // harness and writes its report is not, so a client must not retry it.
      if (entry.annotations?.readOnlyHint === true) continue;
      expect(entry.annotations?.destructiveHint, entry.name).toBe(true);
      expect(entry.annotations?.idempotentHint, entry.name).toBe(false);
    }
  });
});
