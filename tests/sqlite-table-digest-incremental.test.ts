import { createHash } from "node:crypto";
import { expect, it } from "vitest";
import { digestTableRows } from "../src/shields/formats/sqlite.js";

const bigintToText = (_key: string, value: unknown): unknown =>
  typeof value === "bigint" ? value.toString() : value;

/** The digest the shield used before it streamed rows: one JSON string per table. */
function materialisedDigest(rows: readonly unknown[]): string {
  return createHash("sha256")
    .update(JSON.stringify(rows, bigintToText))
    .digest("hex");
}

it("digests a table exactly like the materialised JSON string", () => {
  const rows = [
    { id: 1, name: "alpha", archived: null },
    { id: 2, name: "beta", blob: Buffer.from([1, 2, 3]) },
    { id: 3n, name: "gamma", ratio: 0.5 },
  ];
  expect(digestTableRows(rows)).toEqual({ rowCount: 3, sha256: materialisedDigest(rows) });
});

it("streams any iterable so a large table is never materialised as one array", () => {
  function* rows(): Generator<{ readonly id: number }> {
    for (let id = 0; id < 3; id++) yield { id };
  }
  expect(digestTableRows(rows())).toEqual({
    rowCount: 3,
    sha256: materialisedDigest([{ id: 0 }, { id: 1 }, { id: 2 }]),
  });
});

it("digests an empty table as an empty JSON array", () => {
  expect(digestTableRows([])).toEqual({ rowCount: 0, sha256: materialisedDigest([]) });
});