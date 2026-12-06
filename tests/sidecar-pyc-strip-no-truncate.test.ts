import { describe, expect, it } from "vitest";
import {
  PYC_SIDECAR_MARSHAL_MARKER,
  stripPycSidecarMarshalNote,
} from "../src/shields/runtime/sidecar-entangle.js";

/**
 * Re-binding a `.pyc` first removes the note a previous binding planted, so the
 * pass is idempotent. That removal took `lastIndexOf(marker)` and, when the five
 * bytes before the marker were not a framed `TYPE_ASCII` record, fell through to
 * `buf.subarray(0, at - 5)` — deleting the tail of the marshaled code object.
 *
 * The read side already treats an unframed marker as "not mine" and returns
 * `null`. The stripper must behave the same way: delete only a record it
 * positively identified, and leave anything else untouched.
 */

const MARKER = Buffer.from(PYC_SIDECAR_MARSHAL_MARKER, "utf8");

function bodyWithUnframedMarker(): Buffer {
  return Buffer.concat([
    Buffer.from([0x63, 0x00, 0x00, 0x00, 0x00]), // a marshal code-object prefix
    Buffer.from("customer-constant-mentioning-", "latin1"),
    MARKER,
    Buffer.from("not-a-trailer", "latin1"),
  ]);
}

function bodyWithFramedRecord(): Buffer {
  const payload = Buffer.concat([MARKER, Buffer.from("v1;digest=deadbeef", "latin1")]);
  const record = Buffer.alloc(5 + payload.length);
  record[0] = 0x61; // TYPE_ASCII
  record.writeUInt32LE(payload.length, 1);
  payload.copy(record, 5);
  return Buffer.concat([
    Buffer.from([0x63, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from("code-bytes", "latin1"),
    record,
    Buffer.from("AFTER", "latin1"),
  ]);
}

describe("stripPycSidecarMarshalNote removes only its own framed record", () => {
  it("leaves the artifact byte-identical when the marker is not framed", () => {
    const body = bodyWithUnframedMarker();

    const out = stripPycSidecarMarshalNote(body);

    expect(out.equals(body)).toBe(true);
  });

  it("still drops a framed record and keeps the bytes around it", () => {
    const body = bodyWithFramedRecord();

    const out = stripPycSidecarMarshalNote(body);

    expect(out.toString("latin1")).toBe(
      Buffer.concat([
        Buffer.from([0x63, 0x00, 0x00, 0x00, 0x00]),
        Buffer.from("code-bytes", "latin1"),
        Buffer.from("AFTER", "latin1"),
      ]).toString("latin1"),
    );
  });
});
