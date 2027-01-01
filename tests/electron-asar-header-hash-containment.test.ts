import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { computeAsarHeaderSha256 } from "../src/shields/formats/electron-asar-integrity.js";

function headerBuffer(json: Buffer, overrides: { headerSize?: number; innerPickleSize?: number; jsonStringSize?: number } = {}): Buffer {
  const aligned = Math.ceil(json.length / 4) * 4;
  const innerPickleSize = overrides.innerPickleSize ?? aligned + 4;
  const headerSize = overrides.headerSize ?? innerPickleSize + 4;
  const jsonStringSize = overrides.jsonStringSize ?? json.length;
  const buf = Buffer.alloc(Math.max(8 + headerSize, 16 + jsonStringSize) + 4, 0);
  buf.writeUInt32LE(4, 0);
  buf.writeUInt32LE(headerSize, 4);
  buf.writeUInt32LE(innerPickleSize, 8);
  buf.writeUInt32LE(jsonStringSize, 12);
  json.copy(buf, 16);
  return buf;
}

describe("computeAsarHeaderSha256 mirrors the ASAR header framing checks", () => {
  it("hashes the JSON bytes of a valid Pickle-framed header", () => {
    const json = Buffer.from("{\"files\":{}}", "utf8");
    const buf = headerBuffer(json);
    expect(computeAsarHeaderSha256(buf)).toBe(createHash("sha256").update(json).digest("hex"));
  });

  it("refuses a jsonStringSize that runs past the declared header", () => {
    const json = Buffer.from("{\"files\":{}}", "utf8");
    // headerSize = 12 (data base 20) but jsonStringSize = 12 ends at 28: still
    // inside the buffer, yet past the declared header boundary.
    const buf = headerBuffer(json, { headerSize: 12, innerPickleSize: 8, jsonStringSize: 12 });
    expect(computeAsarHeaderSha256(buf)).toBeUndefined();
  });

  it("refuses an inner pickle size below the four-byte length field", () => {
    const json = Buffer.from("{\"files\":{}}", "utf8");
    const buf = headerBuffer(json, { headerSize: 16, innerPickleSize: 0 });
    expect(computeAsarHeaderSha256(buf)).toBeUndefined();
  });
});
