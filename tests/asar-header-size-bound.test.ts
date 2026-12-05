import { describe, expect, it } from "vitest";
import { packAsarBuffer, unpackAsarBuffer } from "../src/shields/formats/asar.js";

const MAX_HEADER_JSON = 32 * 1024 * 1024;

/**
 * Frames an asar whose declared header JSON is `jsonStringSize` bytes. The
 * bounds checks in `unpackAsarBuffer` are satisfied, so only an explicit
 * header-size ceiling can stop the parse.
 */
function asarWithHeaderSize(jsonStringSize: number): Buffer {
  const headerSize = 8 + jsonStringSize;
  const buf = Buffer.alloc(16 + jsonStringSize);
  buf.writeUInt32LE(4, 0);
  buf.writeUInt32LE(headerSize, 4);
  buf.writeUInt32LE(4, 8);
  buf.writeUInt32LE(jsonStringSize, 12);
  buf.write('{"files":{}}', 16, "utf8");
  return buf;
}

describe("asar header JSON size ceiling", () => {
  it("refuses a header larger than the ceiling before parsing it", () => {
    const oversized = asarWithHeaderSize(MAX_HEADER_JSON + 1);

    expect(() => unpackAsarBuffer(oversized)).toThrow(/header JSON/i);
  });

  it("still unpacks an ordinary archive", () => {
    const packed = packAsarBuffer([
      { relativePath: "index.js", content: Buffer.from("module.exports = 1;\n") },
    ]);

    expect(unpackAsarBuffer(packed).map((f) => f.relativePath)).toContain("index.js");
  });
});
