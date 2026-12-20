import { mkdtempSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * `readBoundedRegularFile` checks `lstat` before opening, but a regular file
 * can be swapped for another regular file between that check and `open`.
 * The opened descriptor must still be the file that was checked.
 */
let swapPath = "";
let swapSource = "";
let armed = false;

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return {
    ...actual,
    openSync: (...args: Parameters<typeof actual.openSync>) => {
      if (armed && String(args[0]) === swapPath) {
        armed = false;
        actual.renameSync(swapSource, swapPath);
      }
      return actual.openSync(...args);
    },
  };
});

import { readBoundedRegularFile } from "../src/core/bounded-read.js";

describe("readBoundedRegularFile descriptor identity", () => {
  let dir: string;

  beforeEach(() => {
    armed = false;
    swapPath = "";
    swapSource = "";
    dir = mkdtempSync(join(tmpdir(), "bla-bounded-identity-"));
  });

  afterEach(() => {
    armed = false;
    rmSync(dir, { recursive: true, force: true });
  });

  it("refuses a file swapped in between lstat and open", () => {
    const target = join(dir, "target.bin");
    const replacement = join(dir, "replacement.bin");
    writeFileSync(target, Buffer.from("checked-file"), "utf8");
    writeFileSync(replacement, Buffer.from("swapped-file-contents"), "utf8");
    swapPath = target;
    swapSource = replacement;
    armed = true;

    const result = readBoundedRegularFile(target, 1024);

    expect(armed).toBe(false); // the swap ran before open
    expect(result.kind).toBe("not-regular");
    expect(result.kind === "not-regular" ? result.detail : "").toMatch(/different file/i);
    expect(result.kind === "ok" ? result.bytes.toString("utf8") : "").not.toContain(
      "swapped-file-contents",
    );
  });

  it("still reads an unchanged regular file", () => {
    const target = join(dir, "plain.bin");
    writeFileSync(target, Buffer.from("plain-bytes"), "utf8");

    const result = readBoundedRegularFile(target, 1024);

    expect(result.kind).toBe("ok");
    if (result.kind === "ok") {
      expect(result.bytes.toString("utf8")).toBe("plain-bytes");
    }
  });
});
