import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { inspectReleaseExposure } from "../src/core/release-exposure.js";
const roots: string[] = [];
function inspect(map: unknown) { const root=mkdtempSync(join(tmpdir(), "bla-index-map-")); roots.push(root); const path=join(root,"bundle.map"); const raw=JSON.stringify(map); writeFileSync(path,raw); const report=inspectReleaseExposure(path); expect(readFileSync(path,"utf8")).toBe(raw); return report; }
afterEach(() => roots.splice(0).forEach(root => rmSync(root, {recursive:true, force:true})));
const leaf={version:3,sources:["private.ts"],sourcesContent:["private text 🙂"],mappings:""};
const section=(map: unknown, line=0)=>({offset:{line,column:0},map});
it("counts embedded text in nested indexed maps without exposing source names or text", () => {
  const report=inspect({version:3,sections:[section(leaf),section({version:3,sections:[section(leaf)]},10)]});
  expect(report.status).toBe("complete");
  expect(report.findings).toEqual([expect.objectContaining({embeddedSourceCount:2,embeddedSourceBytes:Buffer.byteLength("private text 🙂")*2})]);
  expect(JSON.stringify(report)).not.toMatch(/private/);
  expect(report).toMatchObject({networkAccessed:false,targetModified:false});
});
it("accepts an empty index without inventing embedded content", () => {
  expect(inspect({version:3,sections:[]})).toMatchObject({status:"complete",findings:[]});
});
it("keeps known embedded content but reports URL sections as incomplete without fetching", () => {
  const report=inspect({version:3,sections:[section(leaf),{offset:{line:10,column:0},url:"https://private.invalid/token"}]});
  expect(report.status).toBe("partial");
  expect(report.findings[0]?.embeddedSourceCount).toBe(1);
  expect(report.limitations).toContainEqual({file:"bundle.map",reason:"external-indexed-map-not-inspected"});
  expect(JSON.stringify(report)).not.toContain("private");
});
it.each([null,{}, {offset:{line:-1,column:0},map:leaf}])("marks malformed index sections incomplete", value => {
  expect(inspect({version:3,sections:[value]}).status).toBe("partial");
});
it("bounds recursive index sections", () => {
  let map: unknown=leaf;
  for(let i=0;i<20;i++)map={version:3,sections:[section(map)]};
  expect(inspect(map)).toMatchObject({status:"partial",findings:[]});
});
it("bounds the number of inspected index sections", () => {
  const report=inspect({version:3,sections:Array.from({length:1025},(_,i)=>section(leaf,i))});
  expect(report.status).toBe("partial");
  expect(report.findings[0]?.embeddedSourceCount).toBe(1024);
  expect(report.limitations).toContainEqual({file:"bundle.map",reason:"indexed-map-section-limit"});
});
