import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { readPackageRuntimeEntries, readPythonDeclaredEntryModules } from "../src/core/dev-tooling.js";
const roots: string[] = [];
function root() { const path=mkdtempSync(join(tmpdir(), "bla-manifest-bounds-")); roots.push(path); return path; }
afterEach(() => roots.splice(0).forEach(path => rmSync(path, {recursive:true, force:true})));
it("does not read oversized package manifests as runtime entry inventories", () => {
  const dir=root();
  writeFileSync(join(dir,"package.json"), JSON.stringify({main:"main.js", description:"x".repeat(512*1024)}));
  expect([...readPackageRuntimeEntries(dir)]).toEqual([]);
});
it("accepts manifests exactly at the bounded size and ordinary Python declarations", () => {
  const dir=root();
  const json=JSON.stringify({main:"main.js"});
  writeFileSync(join(dir,"package.json"), json.padEnd(512*1024," "));
  writeFileSync(join(dir,"pyproject.toml"), '[project.scripts]\napp="pkg.cli:main"\n');
  expect([...readPackageRuntimeEntries(dir)]).toEqual([join(dir,"main.js")]);
  expect(readPythonDeclaredEntryModules(dir)).toEqual(["pkg.cli"]);
});
