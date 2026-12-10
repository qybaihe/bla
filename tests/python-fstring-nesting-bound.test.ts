import { describe, expect, it } from "vitest";
import {
  InvalidPythonSourceError,
  findCustomerPythonFunctionDefs,
  tokenizePythonSource,
} from "../src/shields/formats/python-ast-weave.js";

/**
 * PEP 701 makes an f-string replacement field a real expression, so a nested
 * f-string makes the scanner recurse. It had no depth counter: a hostile literal
 * nested a few thousand deep exhausted the V8 stack with a RangeError that is not
 * InvalidPythonSourceError, so it slipped past every `catch` and crashed the
 * harden run instead of refusing the file. The scanner must stay bounded and
 * refuse with the typed error.
 */

/** `f"{f"{…1…}"}"` nested `levels` deep (PEP 701 reuses the same quote). */
function nestedFString(levels: number): string {
  let expr = "1";
  for (let i = 0; i < levels; i++) expr = `f"{${expr}}"`;
  return expr;
}

describe("python f-string nesting bound", () => {
  it("tokenises a modestly nested f-string", () => {
    expect(() => tokenizePythonSource(`X = ${nestedFString(5)}\n`)).not.toThrow();
  });

  it("refuses a pathologically nested f-string with the typed error, not a RangeError", () => {
    const source = `X = ${nestedFString(5000)}\n`;
    expect(() => tokenizePythonSource(source)).toThrow(InvalidPythonSourceError);
    expect(() => tokenizePythonSource(source)).toThrow(/nesting/i);
  });

  it("degrades gracefully where the weave catches the refusal", () => {
    const deep = `def f():\n    return ${nestedFString(5000)}\n`;
    expect(findCustomerPythonFunctionDefs(deep, new Set())).toEqual([]);

    const shallow = `def f():\n    return ${nestedFString(5)}\n`;
    expect(findCustomerPythonFunctionDefs(shallow, new Set()).length).toBe(1);
  });
});
