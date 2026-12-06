import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { resolveSupportedAgentClients } from "../src/setup/clients.js";
import { runSetup, runUninstall } from "../src/setup/setup.js";
const homes: string[] = [];
function home() { const path = mkdtempSync(join(tmpdir(), "bla-selection-")); homes.push(path); return path; }
afterEach(() => homes.splice(0).forEach(path => rmSync(path, {recursive:true, force:true})));

it.each([false, true])("rejects a mixed valid/unknown setup selection before any write (dryRun=%s)", dryRun => {
  const root = home();
  expect(() => runSetup({homeDir:root, clientIds:["cursor", "curzor"], yes:true, dryRun})).toThrow(/unknown.*curzor/i);
  expect(readdirSync(root)).toEqual([]);
});
it("rejects a mixed uninstall selection before removing any registration", () => {
  const root = home();
  expect(runSetup({homeDir:root, clients:["cursor"], yes:true}).status).toBe("applied");
  const path = resolveSupportedAgentClients(root).find(c => c.id === "cursor")!.configPath;
  const before = readFileSync(path, "utf8");
  expect(() => runUninstall({homeDir:root, clients:["cursor", "curzor"]})).toThrow(/unknown.*curzor/i);
  expect(readFileSync(path, "utf8")).toBe(before);
});
