import { describe, expect, it } from "vitest";
import { assembleExhaustionRuntime } from "../src/shields/exhaustion/index.js";
import { assembleDeceptionRuntime } from "../src/shields/deception/index.js";

/**
 * Both assemblers parsed each fragment on its own and never parsed the joined
 * text, which is what actually reaches the AST shield. Two fragments that are
 * each valid can still collide once concatenated (a duplicate top-level
 * declaration here), and that shipped a load-time SyntaxError into every
 * hardened artifact.
 */
describe("joined runtime assembly", () => {
  it("rejects an exhaustion concatenation whose fragments collide", () => {
    expect(() =>
      assembleExhaustionRuntime([
        { owner: "obligation-flooder", code: "const sharedHelper = 1;" },
        { owner: "callgraph-labyrinth", code: "const sharedHelper = 2;" },
      ]),
    ).toThrow(/exhaustion runtime .*not valid JavaScript/);
  });

  it("ships an exhaustion concatenation that parses", () => {
    expect(assembleExhaustionRuntime([{ owner: "a", code: "const a = 1;" }, { owner: "b", code: "const b = 2;" }])).toContain(
      "const b = 2;",
    );
  });

  it("rejects a deception concatenation whose fragments collide", () => {
    expect(() =>
      assembleDeceptionRuntime([
        { owner: "shadow-business-logic", code: "const sharedDecoy = 1;" },
        { owner: "architecture-mirage", code: "const sharedDecoy = 2;" },
      ]),
    ).toThrow(/deception runtime .*not valid JavaScript/);
  });

  it.each([
    ["exhaustion", assembleExhaustionRuntime],
    ["deception", assembleDeceptionRuntime],
  ])("judges the %s runtime by the joined text, not by each fragment", (_suite, assemble) => {
    const fragments = [
      { owner: "a", code: "const value =" },
      { owner: "b", code: "42;" },
    ];
    expect(assemble(fragments)).toBe("const value =\n\n42;");
  });

  it("ships a deception concatenation that parses", () => {
    expect(assembleDeceptionRuntime([{ owner: "a", code: "const a = 1;" }, { owner: "b", code: "const b = 2;" }])).toContain(
      "const b = 2;",
    );
  });
});
