import { describe, expect, it } from "vitest";
import { parseDexLayout } from "../src/shields/formats/dex-layout.js";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

// SF-21 (parser part): declared counts in class_data / code_item handlers are
// attacker-controlled u32s. Absurd counts must fail fast (null layout from
// parseDexLayout, i.e. fail-closed), never spin a huge loop first.
const root = join(dirname(fileURLToPath(import.meta.url)), "..");

function uleb(value: number): Buffer {
  const out: number[] = [];
  let v = value >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return Buffer.from(out);
}

describe("DEX malformed counter guards", () => {
  it("source guards count-driven walks with explicit bounds", () => {
    const src = readFileSync(join(root, "src", "shields", "formats", "dex-layout.ts"), "utf8");
    expect(src).toMatch(/MAX_DEX_.*COUNT|requireCountWithin|assertCountBounded/);
  });

  it("returns null (fail-closed) for a DEX header claiming absurd counts", () => {
    const buf = Buffer.concat([uleb(0x80000000), uleb(0), uleb(0), uleb(0), Buffer.alloc(64)]);
    expect(parseDexLayout(buf)).toBeNull();
  });
});
