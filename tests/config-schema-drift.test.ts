import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const read = (rel: string): string => readFileSync(join(ROOT, rel), "utf8");

/** Pull the `readonly <name>?:` fields out of an exported interface block. */
function interfaceFields(source: string, name: string): string[] {
  const start = source.indexOf(`export interface ${name} {`);
  expect(start, `${name} must exist in the source`).toBeGreaterThanOrEqual(0);
  const end = source.indexOf("\n}", start);
  return [...source.slice(start, end).matchAll(/^\s+readonly\s+([A-Za-z_$][\w$]*)\??:/gm)].map(
    (match) => match[1]!,
  );
}

/**
 * `.blarc` / `bla.config.json` is hand-edited. When a key is read by the parser
 * but absent from the published schema, an editor can flag as it valid and the
 * operator gets no autocomplete or typo help. Pin the two together.
 */
describe("bla.config schema drift", () => {
  it("declares every BlaProjectConfig field in the published schema", () => {
    const fields = interfaceFields(read("src/core/config.ts"), "BlaProjectConfig");
    const schema = JSON.parse(read("website/schemas/bla.config.v1.json")) as {
      properties?: Record<string, unknown>;
    };
    const declared = new Set(Object.keys(schema.properties ?? {}));
    const missing = fields.filter((field) => field !== "$schema" && !declared.has(field));
    expect(missing, `website/schemas/bla.config.v1.json is missing: ${missing.join(", ")}`).toEqual(
      [],
    );
  });
});
