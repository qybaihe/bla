import { chmodSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { inspectWasmBinary } from "../src/shields/formats/wasm.js";

const probesPath = join(process.cwd(), "scripts/redteam/lib/probes.mjs");
const MINIMAL_WASM = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

function listProbeTempDirs(): Set<string> {
  return new Set(
    readdirSync(tmpdir()).filter((name) => name.startsWith("bla-rt-")),
  );
}

function expectNoNewProbeTempDirs(before: Set<string>): void {
  const leaked = [...listProbeTempDirs()].filter((name) => !before.has(name));
  expect(leaked).toEqual([]);
}

describe("red-team probe temp directory cleanup", () => {
  const savedTshark = process.env.REA_TSHARK_COMMAND;
  const savedWabt = process.env.REA_WABT_BIN_DIRECTORY;
  const scratchDirs: string[] = [];

  afterEach(() => {
    if (savedTshark === undefined) delete process.env.REA_TSHARK_COMMAND;
    else process.env.REA_TSHARK_COMMAND = savedTshark;
    if (savedWabt === undefined) delete process.env.REA_WABT_BIN_DIRECTORY;
    else process.env.REA_WABT_BIN_DIRECTORY = savedWabt;
    for (const dir of scratchDirs.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  function scratch(): string {
    const dir = mkdtempSync(join(tmpdir(), "bla-test-rt-cleanup-"));
    scratchDirs.push(dir);
    return dir;
  }

  it("cleans up PCAP, safetensors, GGUF, ASAR, Wabt WASM, SQLite, and Electron fuse temp dirs on return and throw", async () => {
    const probes = await import(probesPath);
    const binDir = scratch();

    const fakeTshark = join(binDir, process.platform === "win32" ? "fake-tshark.cmd" : "fake-tshark");
    if (process.platform === "win32") {
      writeFileSync(fakeTshark, "@echo off\r\necho {\"mock\":true}\r\n");
    } else {
      writeFileSync(fakeTshark, "#!/bin/sh\necho '{\"mock\":true}'\n");
      chmodSync(fakeTshark, 0o755);
    }
    process.env.REA_TSHARK_COMMAND = fakeTshark;

    const wabtDir = join(binDir, "wabt");
    mkdirSync(wabtDir, { recursive: true });
    for (const tool of ["wasm-validate", "wasm-objdump", "wasm2wat"]) {
      writeFileSync(join(wabtDir, tool), "");
    }
    process.env.REA_WABT_BIN_DIRECTORY = wabtDir;

    const parsedTshark = {
      packetCount: 1,
      partial: false,
      protocolCount: 1,
      httpRequestUriCount: 0,
      dnsQueryCount: 0,
      dnsLimitations: [],
    };
    const pcapRea = {
      PCAP_TSHARK_PASSES: { fieldPass: [], dnsPass: [], fieldCount: 1 },
      TSHARK_JSON_MAX_BYTES: 1024 * 1024,
      parseTsharkJsonOutput: async () => parsedTshark,
    };
    let before = listProbeTempDirs();
    await probes.probePcap(pcapRea, Buffer.alloc(24), "before");
    expectNoNewProbeTempDirs(before);
    before = listProbeTempDirs();
    await probes.probePcap(
      { ...pcapRea, TSHARK_JSON_MAX_BYTES: 1 },
      Buffer.alloc(24),
      "after",
    );
    expectNoNewProbeTempDirs(before);

    class MockHeaderReader {
      private readonly fh: { read: (buf: Buffer, off: number, len: number, pos: number) => Promise<unknown> };
      constructor(fh: { read: (buf: Buffer, off: number, len: number, pos: number) => Promise<unknown> }) {
        this.fh = fh;
      }
      async take(n: number): Promise<Buffer> {
        const buf = Buffer.alloc(n);
        await this.fh.read(buf, 0, n, 0);
        return buf;
      }
    }
    before = listProbeTempDirs();
    await probes.probeSafetensors(
      {
        ModelHeaderReader: MockHeaderReader,
        readSafetensorsHeader: async () => ({ tensors: [{}], metadata: [], limitations: [] }),
      },
      Buffer.alloc(16),
      "before",
    );
    expectNoNewProbeTempDirs(before);
    before = listProbeTempDirs();
    await probes.probeSafetensors(
      {
        ModelHeaderReader: MockHeaderReader,
        readSafetensorsHeader: async () => {
          throw new Error("bad header");
        },
      },
      Buffer.alloc(16),
      "after",
    );
    expectNoNewProbeTempDirs(before);

    class MockGgufHeader {
      async read(): Promise<unknown> {
        return { version: 3, tensors: [], metadata: [], limitations: [] };
      }
    }
    before = listProbeTempDirs();
    const badMagic = await probes.probeGguf(
      { ModelHeaderReader: MockHeaderReader, GgufHeader: MockGgufHeader },
      Buffer.from("NOPE1234"),
      "before",
    );
    expect(badMagic.status).toBe("error");
    expectNoNewProbeTempDirs(before);
    before = listProbeTempDirs();
    await probes.probeGguf(
      { ModelHeaderReader: MockHeaderReader, GgufHeader: MockGgufHeader },
      Buffer.from("GGUF1234"),
      "after",
    );
    expectNoNewProbeTempDirs(before);

    const asarHeader = Buffer.alloc(20);
    asarHeader.writeUInt32LE(16, 0);
    asarHeader.writeUInt32LE(2, 12);
    asarHeader.write("{}", 16, "ascii");
    const asarRea = {
      admitAsarHeader: async () => ({ headerBytes: 12, archiveBytes: 20, jsonBytes: 2 }),
      readAsarListing: async () => [{ path: "index.js" }],
    };
    before = listProbeTempDirs();
    await probes.probeAsar(asarRea, asarHeader, "before");
    expectNoNewProbeTempDirs(before);
    before = listProbeTempDirs();
    await probes.probeAsar(
      {
        ...asarRea,
        admitAsarHeader: async () => {
          throw new Error("asar header exceeds budget");
        },
      },
      asarHeader,
      "after",
    );
    expectNoNewProbeTempDirs(before);

    const bla = {
      inspectWasmBinary,
      inspectSqliteBuffer: () => ({ honeyTablesCount: 0, tableNames: [], blaProtected: false }),
    };
    class MockWabtProvider {
      async inspect(): Promise<unknown> {
        return {
          ok: true,
          value: {
            validation: "ok",
            exports: [],
            wat: { text: "" },
            interface: { entries: [], state: "complete", issues: [] },
          },
        };
      }
      async close(): Promise<void> {}
    }
    before = listProbeTempDirs();
    await probes.probeWasm(
      { WASM_INTERFACE_REPRESENTATION_BYTES: 1024, WabtArtifactProvider: MockWabtProvider },
      bla,
      MINIMAL_WASM,
      "before",
    );
    expectNoNewProbeTempDirs(before);
    class FailingWabtProvider extends MockWabtProvider {
      override async inspect(): Promise<unknown> {
        return { ok: false, error: new Error("wabt failed") };
      }
    }
    before = listProbeTempDirs();
    await probes.probeWasm(
      { WASM_INTERFACE_REPRESENTATION_BYTES: 1024, WabtArtifactProvider: FailingWabtProvider },
      bla,
      MINIMAL_WASM,
      "after",
    );
    expectNoNewProbeTempDirs(before);

    before = listProbeTempDirs();
    const sqliteOut = await probes.probeSqlite(
      {
        inspectSqliteDatabaseSnapshot: () => ({ schema: { tables: [] }, limitations: [] }),
      },
      bla,
      Buffer.alloc(100, 1),
      "before",
    );
    if (sqliteOut.status !== "capability_gated" && sqliteOut.status !== "skipped") {
      expectNoNewProbeTempDirs(before);
    }

    before = listProbeTempDirs();
    await probes.probeElectronFuses(
      { readElectronFuseImage: async () => ({ sentinels: [{}], slices: [{}] }) },
      Buffer.alloc(16),
      "before",
    );
    expectNoNewProbeTempDirs(before);
    before = listProbeTempDirs();
    await probes.probeElectronFuses(
      {
        readElectronFuseImage: async () => {
          throw new Error("fuse read failed");
        },
      },
      Buffer.alloc(16),
      "after",
    );
    expectNoNewProbeTempDirs(before);
  });
});
