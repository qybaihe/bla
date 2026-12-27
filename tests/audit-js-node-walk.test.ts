import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse } from "@babel/parser";
import _traverse from "@babel/traverse";
import { afterEach, describe, expect, it } from "vitest";
import { auditTarget } from "../src/engine/auditor.js";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";

const traverse = ((_traverse as unknown as { default?: unknown }).default ??
  _traverse) as typeof _traverse;

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function audit(name: string, source: string) {
  const dir = mkdtempSync(join(tmpdir(), "bla-audit-walk-"));
  dirs.push(dir);
  const file = join(dir, name);
  writeFileSync(file, source);
  return auditTarget(file);
}

function babelNodeCount(source: string): number {
  let count = 0;
  const ast = parse(source, {
    sourceType: "unambiguous",
    plugins: ["typescript", "jsx", "decorators-legacy"],
    errorRecovery: true,
  });
  traverse(ast, { noScope: true, enter: () => void count++ });
  return count;
}

const PLAIN = `
class Ledger { get grow() { return [, 1]; } }
function settle(a, { b } = {}, ...rest) { return a?.b ?? \`x\${b}\`; }
ipcMain.handle("settle", settle);
fetch("/api/settle");
`;
const TYPED = `
enum E { A = 1 }
export function pick<T extends object>(this: Window, v: T): v is T { return v as T; }
`;

describe("audit JS walk", () => {
  it("visits the nodes @babel/traverse visits", () => {
    const hardened = transformJavaScriptWithBlaShield(PLAIN, {
      seed: "audit-walk",
      intensity: "bankrupt",
      filename: "app.js",
    }).code;
    for (const [name, source] of [
      ["plain.js", PLAIN],
      ["typed.ts", TYPED],
      ["hardened.js", hardened],
    ] as const) {
      expect(audit(name, source).reaSimulation.visitedAstNodes).toBe(babelNodeCount(source));
    }
  });

  it("audits a member chain nested deeper than a recursive walk survives", () => {
    const deep = `a${".b".repeat(2000)};fetch("/api/end");`;
    expect(audit("deep.js", deep).reaSimulation).toMatchObject({
      parseStatus: "complete",
      routesDiscovered: 1,
    });
  });

  it("still reports functions, classes, IPC channels and routes with their lines", () => {
    const { exposedItems, reaSimulation } = audit("plain.js", PLAIN);
    expect(reaSimulation).toMatchObject({ totalFunctions: 1, ipcChannelsTotal: 1, routesDiscovered: 1 });
    expect(exposedItems.map((item) => `${item.kind}:${item.name}@${item.location}`)).toEqual(
      expect.arrayContaining([
        "function:settle@plain.js:3",
        "class:Ledger@plain.js:2",
        "ipc-channel:settle@plain.js:4",
        "route:/api/settle@plain.js:5",
      ]),
    );
  });
});
