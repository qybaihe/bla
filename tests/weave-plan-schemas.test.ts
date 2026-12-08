import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  WEAVE_DECOY_SCHEMA,
  WEAVE_VERIFY_SCHEMA,
  buildWeavePlan,
  verifyWeaveTarget,
} from "../src/shields/weave/weave-decoy.js";

const temps: string[] = [];
afterEach(() => {
  for (const dir of temps.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface PublishedSchema {
  readonly $schema: string;
  readonly $id: string;
  readonly required?: readonly string[];
  readonly properties: Record<string, { readonly const?: string }>;
}

function loadSchema(file: string): PublishedSchema {
  return JSON.parse(readFileSync(join("website", "schemas", file), "utf8")) as PublishedSchema;
}

function fixtureDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-weave-schema-"));
  temps.push(dir);
  writeFileSync(
    join(dir, "license.js"),
    [
      'const licenseKey = "abcd";',
      "function verifyLicense(input) {",
      "  return input === licenseKey;",
      "}",
      "module.exports = { verifyLicense };",
      "",
    ].join("\n"),
  );
  return dir;
}

describe("weave contract schemas", () => {
  it("publishes both contracts under the ids the code declares", () => {
    const plan = loadSchema("bla-weave-plan.v1.json");
    const verify = loadSchema("bla-weave-verify.v1.json");

    expect(plan.$schema).toBe("https://json-schema.org/draft/2020-12/schema");
    expect(plan.$id).toBe("https://bla.tools/schemas/bla-weave-plan.v1.json");
    expect(plan.properties.schema?.const).toBe(WEAVE_DECOY_SCHEMA);
    expect(plan.required).toContain("schema");

    expect(verify.$schema).toBe("https://json-schema.org/draft/2020-12/schema");
    expect(verify.$id).toBe("https://bla.tools/schemas/bla-weave-verify.v1.json");
    expect(verify.properties.schema?.const).toBe(WEAVE_VERIFY_SCHEMA);
    expect(verify.required).toContain("schema");
  });

  it("describes every top-level field the planner emits", () => {
    const plan = loadSchema("bla-weave-plan.v1.json");
    const emitted = buildWeavePlan(fixtureDir());

    for (const key of Object.keys(emitted)) {
      expect(plan.properties, `bla-weave-plan/v1 is missing ${key}`).toHaveProperty(key);
    }
    for (const key of plan.required ?? []) {
      expect(Object.keys(emitted), `planner no longer emits required field ${key}`).toContain(key);
    }
  });

  it("describes every top-level field the verifier emits", () => {
    const verify = loadSchema("bla-weave-verify.v1.json");
    const emitted = verifyWeaveTarget(fixtureDir());

    for (const key of Object.keys(emitted)) {
      expect(verify.properties, `bla-weave-verify/v1 is missing ${key}`).toHaveProperty(key);
    }
    for (const key of verify.required ?? []) {
      expect(Object.keys(emitted), `verifier no longer emits required field ${key}`).toContain(key);
    }
  });

  it("is covered by the website asset guard so the files cannot silently disappear", () => {
    const guard = readFileSync(join("scripts", "verify-website.mjs"), "utf8");

    expect(guard).toContain("schemas/bla-weave-plan.v1.json");
    expect(guard).toContain("schemas/bla-weave-verify.v1.json");
  });
});
