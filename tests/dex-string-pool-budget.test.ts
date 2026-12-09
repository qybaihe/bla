import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { generateAndroidDexXrefCounter } from "../src/shields/formats/android-dex-xref.js";
import { parseDexLayout } from "../src/shields/formats/dex-layout.js";

/**
 * `string_ids` are offsets, and nothing stopped them from overlapping: `n`
 * `string_id`s pointing into one long NUL-terminated run cost `n × run`, i.e.
 * `len²/16`. A 32 KiB crafted DEX measured 63.7 MiB of array buffers / 370 MiB
 * RSS, and a 64 KiB one ~743 MiB. The parser must bound the aggregate decoded
 * bytes and share one decode for a repeated offset instead of copying per id.
 */
function craftDex(len: number, mode: "same" | "overlap"): Buffer {
  const buf = Buffer.alloc(len, 0x41);
  const n = Math.floor((len - 160) / 8);
  const stringIdsOff = 0x70;
  const mapOff = stringIdsOff + n * 4;
  const x = mapOff + 16;
  buf.fill(0, 0, 0x70);
  Buffer.from("dex\n035\0", "latin1").copy(buf, 0);
  buf.writeUInt32LE(len, 32); // file_size
  buf.writeUInt32LE(0x70, 36); // header_size
  buf.writeUInt32LE(0x12345678, 40); // endian_tag
  buf.writeUInt32LE(mapOff, 52); // map_off
  buf.writeUInt32LE(n, 56); // string_ids_size
  buf.writeUInt32LE(stringIdsOff, 60); // string_ids_off
  buf.writeUInt32LE(1, mapOff); // map count
  buf.writeUInt16LE(0x0000, mapOff + 4); // HEADER_ITEM
  buf.writeUInt32LE(1, mapOff + 8);
  buf.writeUInt32LE(0, mapOff + 12);
  for (let i = 0; i < n; i += 1) {
    buf.writeUInt32LE(mode === "same" ? x : x + i, stringIdsOff + i * 4);
  }
  buf[x] = 0x01; // uleb128 utf16_size for the run's first byte
  buf[len - 1] = 0x00; // the single terminator every run scans to
  return buf;
}

describe("DEX string pool budget", () => {
  it("refuses overlapping string_id runs instead of amplifying memory", () => {
    expect(parseDexLayout(craftDex(8192, "overlap"))).toBeNull();
  });

  it("shares one decode when every string_id points at the same offset", () => {
    const layout = parseDexLayout(craftDex(4096, "same"));
    expect(layout).not.toBeNull();
    expect(layout!.strings.length).toBe(Math.floor((4096 - 160) / 8));
  });

  it("still parses a legitimate generated DEX", () => {
    const dex = generateAndroidDexXrefCounter(new SeededPrng("dex-pool-1"), "stealth").dexBuffer;
    expect(parseDexLayout(dex)).not.toBeNull();
  });
});