import { appendFileSync, mkdtempSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * `readConfigFile` caps the config at `MAX_CONFIG_BYTES` and checks the
 * descriptor's identity, but used to then call `readFileSync(fd, "utf8")`,
 * which reads to EOF. A config that grows or is replaced between the `fstat`
 * and the read was parsed anyway, past the size cap and the snapshot the
 * pre-open `lstat` passed. The manifest and pinned-key readers already re-fstat
 * the descriptor after reading; the config reader must do the same.
 */
let armedPath = "";
let armedFd: number | undefined;
let mutate: "grow" | "shrink" | undefined;

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const mutateIfArmed = (fd: unknown) => {
    if (mutate === undefined || armedFd === undefined || fd !== armedFd) return;
    const action = mutate;
    mutate = undefined;
    if (action === "grow") appendFileSync(armedPath, " ".repeat(64));
    else truncateSync(armedPath, 2);
  };
  return {
    ...actual,
    openSync: (...args: Parameters<typeof actual.openSync>) => {
      const fd = actual.openSync(...args);
      if (armedPath !== "" && String(args[0]) === armedPath) armedFd = fd as number;
      return fd;
    },
    readFileSync: (...args: Parameters<typeof actual.readFileSync>) => {
      mutateIfArmed(args[0]);
      return actual.readFileSync(...args);
    },
    readSync: (...args: Parameters<typeof actual.readSync>) => {
      mutateIfArmed(args[0]);
      return actual.readSync(...args);
    },
  };
});

import { loadBlaConfig } from "../src/core/config.js";

const tempDirs: string[] = [];
function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-config-post-fstat-"));
  tempDirs.push(dir);
  return dir;
}

beforeEach(() => {
  armedPath = "";
  armedFd = undefined;
  mutate = undefined;
});

afterEach(() => {
  armedPath = "";
  armedFd = undefined;
  mutate = undefined;
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("readConfigFile re-checks the descriptor after reading", () => {
  it("refuses a config that grows between fstat and the read", () => {
    const dir = createTempDir();
    const configPath = join(dir, ".blarc");
    writeFileSync(configPath, JSON.stringify({ intensity: "stealth" }), "utf8");
    armedPath = configPath;
    mutate = "grow";

    expect(() => loadBlaConfig(dir)).toThrow(/changed while it was being read/);
    expect(mutate).toBeUndefined(); // the read ran and the growth happened first
  });

  it("refuses a config that shrinks between fstat and the read", () => {
    const dir = createTempDir();
    const configPath = join(dir, ".blarc");
    writeFileSync(configPath, JSON.stringify({ intensity: "maximum" }), "utf8");
    armedPath = configPath;
    mutate = "shrink";

    expect(() => loadBlaConfig(dir)).toThrow(/changed while it was being read/);
  });

  it("still loads an unchanged config", () => {
    const dir = createTempDir();
    const configPath = join(dir, ".blarc");
    writeFileSync(configPath, JSON.stringify({ intensity: "balanced" }), "utf8");
    armedPath = configPath;

    const loaded = loadBlaConfig(dir);
    expect(loaded.sourcePath).toBe(configPath);
    expect(loaded.config.intensity).toBe("balanced");
  });
});
