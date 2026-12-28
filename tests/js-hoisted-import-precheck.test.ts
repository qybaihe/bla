import { describe, expect, it } from "vitest";
import { jsModuleHasHoistedDependencyGraph } from "../src/shields/javascript/ast-shield.js";

describe("hoisted dependency graph: the text pre-check never hides an edge", () => {
  const userEdges = [
    `import "./side-effect.js";`,
    `import x from "./x.js";`,
    `import x, { y as z } from './x.js'`,
    `import x,{y}from"./x.js"`,
    `import * as ns from "pkg";`,
    `import/* note */x from "./x.js";`,
    `import { "string name" as x } from "./x.js";`,
    `import {\n  a, // why\n  b,\n} from "./x.js";`,
    `import from from "./x.js";`,
    `import é from "./x.js";`,
    `import "\\u002e/x.js";`,
    `import data from "./d.json" with { type: "json" };`,
    `export * from "./x.js";`,
    `export * as ns from "./x.js";`,
    `export * as "path" from "./x.js";`,
    `export * as 'fs' from './x.js'`,
    `export { a, b as c } from "./x.js";`,
    `const a = 1; export { a }; export { b } from "./b.js";`,
    `import fs from "node:fs"; import x from "./x.js";`,
    `import(dynamic); import x from "./x.js";`,
    `import ${"a".repeat(5000)} from "./x.js";`,
  ];
  it.each(userEdges)("reports %s", (source) => {
    expect(jsModuleHasHoistedDependencyGraph(source, "app.mjs")).toBe(true);
  });

  const noUserEdges = [
    `import fs from "node:fs"; import { join } from "path"; fs; join;`,
    `import { createRequire } from "node:module"; createRequire(import.meta.url)("./x");`,
    `await import("./x.js"); export const a = 1; export { a as b }; export default a;`,
    `const s = 'import x from "./x.js"'; export default s;`,
    `// import x from "./x.js"\nexport const a = 1;`,
    `const o = { import: 1, export: "export" }; o.import; export { o };`,
    `throw new Error("import the binary snapshot."); export {};`,
    `import x from "./x.js"; const = ;`,
  ];
  it.each(noUserEdges)("does not report %s", (source) => {
    expect(jsModuleHasHoistedDependencyGraph(source, "app.mjs")).toBe(false);
  });
});
