import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { auditTarget } from "../src/engine/auditor.js";

/**
 * A `.bunfs-snapshot` sibling is attacker-controlled input beside the audited
 * native binary. `auditTarget` read it with `existsSync` + `readFileSync`
 * before this fix: a FIFO could block the audit, a symlink was followed, and
 * an oversized file was buffered whole. The sidecar must go through the bounded
 * regular-file reader instead.
 */

const dirs: string[] = [];
function scratch(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** Minimal ELF64 header accepted by the detector and the native inspector. */
function minimalElf64(): Buffer {
  const b = Buffer.alloc(64, 0);
  b.write("\x7fELF", 0, "latin1");
  b[4] = 2; // ELFCLASS64
  b[5] = 1; // ELFDATA2LSB
  b[6] = 1; // EV_CURRENT
  b.writeUInt16LE(2, 16); // ET_EXEC
  b.writeUInt16LE(0x3e, 18); // EM_X86_64
  b.writeUInt32LE(1, 20);
  b.writeUInt16LE(64, 52);
  return b;
}

function bunSidecarBytes(pad = 0): Buffer {
  return Buffer.concat([Buffer.from("\n---- Bun! ----\n", "latin1"), Buffer.alloc(pad, 0x41)]);
}

function nativeReason(report: ReturnType<typeof auditTarget>): string {
  return report.exposedItems.find((item) => item.kind === "native-symbol")?.reason ?? "";
}

const canSymlink = (() => {
  const probe = scratch("bla-sidecar-symlink-probe-");
  try {
    writeFileSync(join(probe, "a"), "a");
    symlinkSync(join(probe, "a"), join(probe, "b"));
    return true;
  } catch {
    return false;
  }
})();

describe("audit .bunfs-snapshot sidecar bounds", () => {
  it("still credits a regular decoy sidecar on a non-Bun binary", () => {
    const dir = scratch("bla-sidecar-regular-");
    const app = join(dir, "app");
    writeFileSync(app, minimalElf64());
    writeFileSync(`${app}.bunfs-snapshot`, bunSidecarBytes());

    expect(nativeReason(auditTarget(app))).toContain("non-Bun decoy sidecar only");
  });

  it("does not credit an oversized sidecar above the configured ceiling", () => {
    const dir = scratch("bla-sidecar-oversized-");
    const app = join(dir, "app");
    writeFileSync(app, minimalElf64());
    writeFileSync(`${app}.bunfs-snapshot`, bunSidecarBytes(2048));

    const reason = nativeReason(auditTarget(app, { maxBunSidecarBytes: 512 }));
    expect(reason).not.toContain("non-Bun decoy sidecar only");
  });

  it("keys the audit cache on the sidecar ceiling", () => {
    const dir = scratch("bla-sidecar-cache-");
    const app = join(dir, "app");
    writeFileSync(app, minimalElf64());
    writeFileSync(`${app}.bunfs-snapshot`, bunSidecarBytes(2048));

    expect(nativeReason(auditTarget(app, { maxBunSidecarBytes: 512 }))).not.toContain(
      "non-Bun decoy sidecar only",
    );
    expect(nativeReason(auditTarget(app))).toContain("non-Bun decoy sidecar only");
  });

  it.skipIf(!canSymlink)("does not follow a symlinked sidecar", () => {
    const dir = scratch("bla-sidecar-symlink-");
    const outside = scratch("bla-sidecar-outside-");
    const app = join(dir, "app");
    writeFileSync(app, minimalElf64());
    const outsideSidecar = join(outside, "decoy.bunfs-snapshot");
    writeFileSync(outsideSidecar, bunSidecarBytes());
    symlinkSync(outsideSidecar, `${app}.bunfs-snapshot`);

    const reason = nativeReason(auditTarget(app));
    expect(reason).not.toContain("non-Bun decoy sidecar only");
  });
});
