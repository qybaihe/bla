import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { describe, expect, it } from "vitest";
import { collectSidecarVerifyParts } from "../src/shields/runtime/sidecar-entangle.js";

function scratch(name: string): string {
  return mkdtempSync(join(tmpdir(), `bla-verify-parts-${name}-`));
}

describe("collectSidecarVerifyParts reads through a bounded, no-follow reader", () => {
  it("refuses a sidecar above the configured ceiling instead of loading it whole", () => {
    const dir = scratch("cap");
    try {
      writeFileSync(join(dir, "sib.bin"), Buffer.alloc(64, 0x41));
      const parts = collectSidecarVerifyParts({
        sidecarPaths: ["sib.bin"],
        baseDir: dir,
        missingPolicy: "fail",
        maxBytes: 8,
      });
      expect(parts.ok).toBe(false);
      if (!parts.ok) expect(parts.reason).toContain("ceiling");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reads a regular sidecar below the ceiling", () => {
    const dir = scratch("ok");
    try {
      writeFileSync(join(dir, "sib.bin"), "payload");
      const parts = collectSidecarVerifyParts({
        sidecarPaths: ["sib.bin"],
        baseDir: dir,
        missingPolicy: "fail",
      });
      expect(parts.ok).toBe(true);
      if (parts.ok) expect(Buffer.from(parts.parts[0]!.bytes).toString("utf8")).toBe("payload");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it.skipIf(process.platform === "win32")("never reads through a symlinked sidecar", () => {
    const dir = scratch("link");
    try {
      writeFileSync(join(dir, "real.bin"), "payload");
      symlinkSync(join(dir, "real.bin"), join(dir, "link.bin"));
      const parts = collectSidecarVerifyParts({
        sidecarPaths: ["link.bin"],
        baseDir: dir,
        missingPolicy: "fail",
      });
      expect(parts.ok).toBe(false);
      if (!parts.ok) expect(parts.reason).toContain("unreadable");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});