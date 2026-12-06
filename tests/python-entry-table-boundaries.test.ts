import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { readPythonDeclaredEntryModules } from "../src/core/dev-tooling.js";
const roots: string[] = [];
afterEach(() => roots.splice(0).forEach(root => rmSync(root, {recursive:true, force:true})));
it.each(["[[tool.poetry.source]]", "[[tool.custom.entries]] # another array"])("stops console entry discovery at %s", header => {
  const root = mkdtempSync(join(tmpdir(), "bla-py-entries-")); roots.push(root);
  writeFileSync(join(root,"pyproject.toml"), `[project.scripts]\nreal = "pkg.cli:main"\n${header}\nname = "not_a_console_module"\nurl = "https://packages.example"\n[project.gui-scripts]\ngui = "pkg.gui:main"\n`);
  expect(readPythonDeclaredEntryModules(root)).toEqual(["pkg.cli", "pkg.gui"]);
});
