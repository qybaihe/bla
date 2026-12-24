import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { auditTarget } from "../src/engine/auditor.js";
import {
  createWasmCustomSection,
  inspectWasmBinary,
  protectWasmBinary,
  readWasmCustomSectionContent,
} from "../src/shields/formats/wasm.js";

/**
 * Real WASM `"name"` Subsection 1 (`namemap`) contract:
 * `protectWasmBinary` must emit a spec-compliant `"name"` custom section
 * carrying Subsection 0 (module name) AND Subsection 1 (function names),
 * binding seed-derived mundane decoy names to defined function indices so
 * `wasm2wat` / REA's Wabt path renders decoy `$names` inline on real
 * functions — without altering `WebAssembly.validate`, export call semantics,
 * `dylink`/`linking`/`reloc.*`/`target_features` preservation, or BLA's
 * structural recognizer (#847).
 *
 * The parser below is written independently from the WebAssembly spec
 * (Custom Sections appendix: `namesec`, `modulenamesubsec`, `funcnamesubsec`,
 * `namemap`) rather than reusing BLA's encoder.
 */

function uleb(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function wasmStr(s: string): number[] {
  const utf8 = [...Buffer.from(s, "utf8")];
  return [...uleb(utf8.length), ...utf8];
}

function section(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function readUleb(buf: Buffer, offset: number): { value: number; next: number } {
  let result = 0;
  let shift = 0;
  let p = offset;
  for (;;) {
    if (p >= buf.length || shift > 28) throw new Error(`bad uleb at ${offset}`);
    const byte = buf[p++]!;
    result += (byte & 0x7f) * 2 ** shift;
    if ((byte & 0x80) === 0) return { value: result, next: p };
    shift += 7;
  }
}

function readName(buf: Buffer, offset: number): { value: string; next: number } {
  const len = readUleb(buf, offset);
  const end = len.next + len.value;
  if (end > buf.length) throw new Error("truncated name");
  return { value: buf.subarray(len.next, end).toString("utf8"), next: end };
}

interface ParsedNameSection {
  readonly subsectionIds: readonly number[];
  readonly moduleName: string | null;
  readonly functionNames: ReadonlyMap<number, string>;
}

/** Strict spec parser for a `"name"` custom-section payload (after the `"name"` string). */
function parseNameSectionPayload(payload: Buffer): ParsedNameSection {
  const subsectionIds: number[] = [];
  let moduleName: string | null = null;
  let functionNames: Map<number, string> | null = null;
  let p = 0;
  while (p < payload.length) {
    const id = payload[p++]!;
    // Subsections must appear at most once and in strictly ascending id order.
    if (subsectionIds.length > 0 && id <= subsectionIds[subsectionIds.length - 1]!) {
      throw new Error(`name subsection id ${id} out of order`);
    }
    const size = readUleb(payload, p);
    const subEnd = size.next + size.value;
    if (subEnd > payload.length) throw new Error(`truncated subsection ${id}`);
    const body = payload.subarray(size.next, subEnd);
    subsectionIds.push(id);

    if (id === 0) {
      const modName = readName(body, 0);
      if (modName.next !== body.length) throw new Error("trailing bytes in Subsection 0");
      moduleName = modName.value;
    } else if (id === 1) {
      const count = readUleb(body, 0);
      let q = count.next;
      let prevIdx = -1;
      const map = new Map<number, string>();
      for (let i = 0; i < count.value; i++) {
        const idx = readUleb(body, q);
        if (idx.value <= prevIdx) throw new Error(`namemap funcidx ${idx.value} not strictly ascending`);
        const nm = readName(body, idx.next);
        map.set(idx.value, nm.value);
        prevIdx = idx.value;
        q = nm.next;
      }
      if (q !== body.length) throw new Error("trailing bytes in Subsection 1 namemap");
      functionNames = map;
    }
    p = subEnd;
  }
  return { subsectionIds, moduleName, functionNames: functionNames ?? new Map() };
}

/** Count imported + defined functions from sections 2 and 3 (independent walk). */
function countFunctions(bytes: Buffer): { imported: number; defined: number } {
  let p = 8;
  let imported = 0;
  let defined = 0;
  while (p < bytes.length) {
    const id = bytes[p++]!;
    const sz = readUleb(bytes, p);
    const end = sz.next + sz.value;
    const body = bytes.subarray(sz.next, end);
    if (id === 2) {
      const cnt = readUleb(body, 0);
      let q = cnt.next;
      for (let i = 0; i < cnt.value; i++) {
        q = readName(body, q).next;
        q = readName(body, q).next;
        const kind = body[q++]!;
        if (kind === 0x00) {
          imported += 1;
          q = readUleb(body, q).next;
        } else {
          throw new Error("fixture uses only func imports");
        }
      }
    } else if (id === 3) {
      defined = readUleb(body, 0).value;
    }
    p = end;
  }
  return { imported, defined };
}

/**
 * Valid module with 2 imported funcs (`env.log_i32`, `env.rand_u32`) and 3
 * defined funcs: index 2 `compute_score(x) = x*42+7`, index 3 `_start` (calls
 * `env.log_i32(1)`), index 4 `run_mix(x) = env.rand_u32() ^ x`.
 */
function importedAndDefinedModule(): Buffer {
  const types = section(1, [
    ...uleb(4),
    0x60, ...uleb(1), 0x7f, ...uleb(0), // (i32) -> ()
    0x60, ...uleb(0), ...uleb(1), 0x7f, // () -> (i32)
    0x60, ...uleb(1), 0x7f, ...uleb(1), 0x7f, // (i32) -> (i32)
    0x60, ...uleb(0), ...uleb(0), // () -> ()
  ]);
  const imports = section(2, [
    ...uleb(2),
    ...wasmStr("env"), ...wasmStr("log_i32"), 0x00, ...uleb(0),
    ...wasmStr("env"), ...wasmStr("rand_u32"), 0x00, ...uleb(1),
  ]);
  const funcs = section(3, [...uleb(3), ...uleb(2), ...uleb(3), ...uleb(2)]);
  const mem = section(5, [...uleb(1), 0x00, ...uleb(1)]);
  const exports = section(7, [
    ...uleb(4),
    ...wasmStr("compute_score"), 0x00, ...uleb(2),
    ...wasmStr("_start"), 0x00, ...uleb(3),
    ...wasmStr("memory"), 0x02, ...uleb(0),
    ...wasmStr("run_mix"), 0x00, ...uleb(4),
  ]);
  const bodies: readonly number[][] = [
    [0x00, 0x20, 0x00, 0x41, 0x2a, 0x6c, 0x41, 0x07, 0x6a, 0x0b],
    [0x00, 0x41, 0x01, 0x10, 0x00, 0x0b],
    [0x00, 0x10, 0x01, 0x20, 0x00, 0x73, 0x0b],
  ];
  const code = section(10, [
    ...uleb(bodies.length),
    ...bodies.flatMap((b) => [...uleb(b.length), ...b]),
  ]);
  return Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...types, ...imports, ...funcs, ...mem, ...exports, ...code]);
}

/** Valid module with a memory and no functions at all (defined count = 0). */
const NO_FUNCS_MODULE = Buffer.from([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x05, 0x03, 0x01, 0x00, 0x01,
  0x07, 0x0a, 0x01, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
]);

function instantiate(bytes: Buffer): WebAssembly.Instance {
  const logged: number[] = [];
  const inst = new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array(bytes)), {
    env: {
      log_i32: (v: number) => { logged.push(v); },
      rand_u32: () => 0x1234,
    },
  });
  (inst as unknown as { __logged: number[] }).__logged = logged;
  return inst;
}

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function which(cmd: string): string | null {
  const probe = spawnSync(process.platform === "win32" ? "where" : "which", [cmd], { encoding: "utf8" });
  return probe.status === 0 ? probe.stdout.trim().split(/\r?\n/)[0] ?? null : null;
}

describe("WASM name custom section Subsection 1 (function namemap)", () => {
  it("emits spec-compliant Subsection 0 + Subsection 1 bound to defined function indices across seeds", () => {
    const raw = importedAndDefinedModule();
    expect(WebAssembly.validate(new Uint8Array(raw))).toBe(true);
    const { imported, defined } = countFunctions(raw);
    expect({ imported, defined }).toEqual({ imported: 2, defined: 3 });

    const moduleNames = new Set<string>();
    const nameSets = new Set<string>();
    for (const seed of Array.from({ length: 12 }, (_, i) => `wasm-name-seed-${i}`)) {
      for (const intensity of ["balanced", "bankrupt"] as const) {
        const res = protectWasmBinary(raw, {
          intensity,
          seed,
          preserveExports: ["compute_score", "run_mix"],
        });
        expect(WebAssembly.validate(new Uint8Array(res.buffer))).toBe(true);

        const namePayload = readWasmCustomSectionContent(res.buffer, "name");
        expect(namePayload).not.toBeNull();
        const parsed = parseNameSectionPayload(namePayload!);

        // Both subsections present, ascending [0, 1].
        expect(parsed.subsectionIds).toEqual([0, 1]);
        expect(parsed.moduleName).toMatch(/^[a-z]+_[a-z]+_[0-9a-f]{6}$/);
        expect(parsed.moduleName).not.toContain("enclave");
        expect(inspectWasmBinary(res.buffer).debugModuleName).toBe(parsed.moduleName);

        // Subsection 1 binds every *defined* index (2, 3, 4), never imported (0, 1).
        expect([...parsed.functionNames.keys()]).toEqual([2, 3, 4]);
        const names = [...parsed.functionNames.values()];
        expect(new Set(names).size).toBe(names.length);
        for (const n of names) {
          expect(n).toMatch(/^[a-z][a-z0-9_]*$/);
          expect(n).not.toMatch(/enclave|tarpit|bla/i);
        }

        if (intensity === "balanced") {
          moduleNames.add(parsed.moduleName!);
          nameSets.add(names.join(","));
          // Same-seed reproducibility.
          const again = protectWasmBinary(raw, { intensity, seed, preserveExports: ["compute_score", "run_mix"] });
          expect(readWasmCustomSectionContent(again.buffer, "name")).toEqual(namePayload);
        }

        // Export call equivalence with imports wired.
        const before = instantiate(raw);
        const after = instantiate(res.buffer);
        const fBefore = before.exports.compute_score as (x: number) => number;
        const fAfter = after.exports.compute_score as (x: number) => number;
        const mBefore = before.exports.run_mix as (x: number) => number;
        const mAfter = after.exports.run_mix as (x: number) => number;
        for (const x of [0, 1, 7, -3, 12345]) {
          expect(fAfter(x)).toBe(fBefore(x));
          expect(mAfter(x)).toBe(mBefore(x));
        }
        (after.exports._start as () => void)();
        expect((after as unknown as { __logged: number[] }).__logged).toEqual([1]);
      }
    }
    expect(moduleNames.size).toBe(12);
    expect(nameSets.size).toBe(12);
  });

  it("omits Subsection 1 when the module defines no functions, while staying valid", () => {
    const res = protectWasmBinary(NO_FUNCS_MODULE, { intensity: "balanced", seed: "no-funcs" });
    expect(WebAssembly.validate(new Uint8Array(res.buffer))).toBe(true);
    const parsed = parseNameSectionPayload(readWasmCustomSectionContent(res.buffer, "name")!);
    expect(parsed.subsectionIds).toEqual([0]);
    expect(parsed.moduleName).toBeTruthy();
    expect(parsed.functionNames.size).toBe(0);
  });

  it("preserves linking-critical custom sections and leaves relocatable modules without a name section", () => {
    const raw = importedAndDefinedModule();
    // Non-relocatable module with target_features + dylink.0: both preserved, name section added.
    const withFeatures = Buffer.concat([
      raw,
      createWasmCustomSection("target_features", Buffer.from([0x01, 0x2b, 0x0a, ...Buffer.from("mutable-gc")])),
      createWasmCustomSection("dylink.0", Buffer.from([0x01, 0x00])),
    ]);
    const nonReloc = protectWasmBinary(withFeatures, { intensity: "balanced", seed: "feat-keep", preserveExports: ["compute_score", "run_mix"] });
    expect(readWasmCustomSectionContent(nonReloc.buffer, "target_features")).not.toBeNull();
    expect(readWasmCustomSectionContent(nonReloc.buffer, "dylink.0")).not.toBeNull();
    expect(parseNameSectionPayload(readWasmCustomSectionContent(nonReloc.buffer, "name")!).subsectionIds).toEqual([0, 1]);

    // Relocatable module (`linking` custom section): preserved verbatim, no name section appended.
    const relocatable = Buffer.concat([
      raw,
      createWasmCustomSection("linking", Buffer.from([0x02, 0x00])),
      createWasmCustomSection("reloc.CODE", Buffer.from([0x05, 0x00])),
    ]);
    const reloc = protectWasmBinary(relocatable, { intensity: "balanced", seed: "reloc-keep" });
    expect(readWasmCustomSectionContent(reloc.buffer, "linking")).toEqual(Buffer.from([0x02, 0x00]));
    expect(readWasmCustomSectionContent(reloc.buffer, "reloc.CODE")).toEqual(Buffer.from([0x05, 0x00]));
    expect(readWasmCustomSectionContent(reloc.buffer, "name")).toBeNull();
  });

  it("keeps BLA's structural recognizer (#847) reporting BLA_PROTECTED", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-wasm-name-"));
    dirs.push(dir);
    const res = protectWasmBinary(importedAndDefinedModule(), {
      intensity: "bankrupt",
      seed: "wasm-name-audit",
      preserveExports: ["compute_score", "run_mix"],
    });
    const out = join(dir, "mod.wasm");
    writeFileSync(out, res.buffer);
    expect(auditTarget(out).protectionStatus).toBe("BLA_PROTECTED");
  });

  it("parses cleanly under wasm2wat / wasm-tools when either is installed", () => {
    const wasm2wat = which("wasm2wat");
    const wasmTools = which("wasm-tools");
    if (!wasm2wat && !wasmTools) return; // dedicated spec parser above covers hosts without WABT/wasm-tools
    const dir = mkdtempSync(join(tmpdir(), "bla-wasm-tool-"));
    dirs.push(dir);
    const res = protectWasmBinary(importedAndDefinedModule(), {
      intensity: "balanced",
      seed: "wasm-tool-parse",
      preserveExports: ["compute_score", "run_mix"],
    });
    const parsed = parseNameSectionPayload(readWasmCustomSectionContent(res.buffer, "name")!);
    const file = join(dir, "mod.wasm");
    writeFileSync(file, res.buffer);
    if (wasm2wat) {
      const wat = spawnSync(wasm2wat, [file], { encoding: "utf8" });
      expect(wat.status, wat.stderr).toBe(0);
      for (const name of parsed.functionNames.values()) {
        expect(wat.stdout).toContain(`$${name}`);
      }
    }
    if (wasmTools) {
      const validate = spawnSync(wasmTools, ["validate", file], { encoding: "utf8" });
      expect(validate.status, validate.stderr).toBe(0);
    }
  });
});
