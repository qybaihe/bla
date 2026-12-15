import { describe, expect, it } from "vitest";
import {
  readZipEntries,
  writeZipArchive,
  UnsupportedArchiveError,
} from "../src/shields/formats/archive.js";

// SF-21 (ZIP writer/reader part): whatever writeZipArchive emits must be
// readable back. Non-ASCII names are refused at write time with a clear
// error instead of producing an archive the reader then rejects.
describe("zip writer/reader symmetry", () => {
  it("round-trips ASCII names", () => {
    const zip = writeZipArchive([{ name: "docs/readme.txt", data: Buffer.from("hello") }]);
    const entries = readZipEntries(zip);
    expect(entries).toHaveLength(1);
    expect(entries[0]!.name).toBe("docs/readme.txt");
    expect(entries[0]!.data.toString("utf8")).toBe("hello");
  });

  it("refuses non-ASCII names at write time", () => {
    expect(() =>
      writeZipArchive([{ name: "café.txt", data: Buffer.from("x") }]),
    ).toThrow(UnsupportedArchiveError);
  });

  it("refuses control-character names at write time", () => {
    expect(() =>
      writeZipArchive([{ name: "bad\u0007name.txt", data: Buffer.from("x") }]),
    ).toThrow(UnsupportedArchiveError);
  });
});
