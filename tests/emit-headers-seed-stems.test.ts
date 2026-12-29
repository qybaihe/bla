import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  emitCompileTimeNativeHeader,
  type NativeHeaderLanguage,
} from "../src/shields/formats/headers.js";

/**
 * Compile-time native header de-fingerprinting contract: `emitCompileTimeNativeHeader`
 * must not ship fixed greppable internal stems (`BLA_SHIELD_H`, `BLA_USED`,
 * `BLA_NOINLINE`, `enclave_tarpit_fn_`, `enclave_keep_fn_table`,
 * `BLA_RUSTC_OVERFLOW_TABLE`, `EnclaveTarpit`, …) that a static de-blinder or
 * `nm` / `.gopclntab` reader can grep out of an unstripped binary, while:
 * - the public `BLA_SHIELD_ANCHOR(x)` macro keeps working for existing callers;
 * - same-seed emission stays byte-reproducible and different seeds diverge;
 * - C (clang/gcc, C and C++, double- and mixed-seed include), Rust, and Go
 *   all compile warning-clean and execute deterministically.
 */

const FORBIDDEN_STEMS = [
  "BLA_SHIELD_H",
  "BLA_USED",
  "BLA_NOINLINE",
  "enclave_tarpit_fn",
  "enclave_tarpit_",
  "enclave_keep_fn_table",
  "enclave_keep_data_table",
  "BLA_RUSTC_OVERFLOW_TABLE",
  "EnclaveTarpit",
  "shadow_heap_slots",
  "ShadowHeapSlots",
  "EnclaveManifests",
  "rustc_path_anchor",
  "library/core/src/enclave.rs",
  "Counter-REA Native",
] as const;

const LANGS: readonly NativeHeaderLanguage[] = ["c", "rust", "go"];
const SEEDS = Array.from({ length: 24 }, (_, i) => `hdr-stem-seed-${i}`);
/** Windows toolchains emit / require a `.exe` suffix for CreateProcess to launch the binary. */
const EXE = process.platform === "win32" ? ".exe" : "";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-hdr-stems-"));
  dirs.push(dir);
  return dir;
}

function hasTool(cmd: string, args: readonly string[] = ["--version"]): boolean {
  const probe = spawnSync(cmd, [...args], { stdio: "ignore" });
  return probe.status === 0;
}

function cTarpitStem(content: string): string {
  const m = /static uint32_t ([a-z_][a-z0-9_]*)_0\(uint32_t seed, int depth\) \{/.exec(content);
  expect(m, "C decoy entry definition not found").not.toBeNull();
  return m![1]!;
}

function rustFnStem(content: string): string {
  const m = /pub fn ([a-z_][a-z0-9_]*)_0\(seed: u32, depth: u32\) -> u32 \{/.exec(content);
  expect(m, "Rust decoy entry definition not found").not.toBeNull();
  return m![1]!;
}

function goFnStem(content: string): string {
  const m = /^func ([A-Za-z_]\w*)0\(seed uint32, depth int\) uint32 \{/m.exec(content);
  expect(m, "Go decoy entry definition not found").not.toBeNull();
  return m![1]!;
}

describe("emitCompileTimeNativeHeader seed-derived identifier scrubbing", () => {
  it("emits no fixed internal stems across 24 seeds, keeps BLA_SHIELD_ANCHOR, and stays reproducible", () => {
    for (const lang of LANGS) {
      const outputs = new Set<string>();
      const stems = new Set<string>();
      for (const seed of SEEDS) {
        for (const intensity of ["balanced", "bankrupt"] as const) {
          const out = emitCompileTimeNativeHeader(lang, { seed, intensity });
          for (const forbidden of FORBIDDEN_STEMS) {
            expect(
              out.content.includes(forbidden),
              `${lang}/${seed}/${intensity} still contains fixed stem ${forbidden}`,
            ).toBe(false);
          }
          // Same-seed reproducibility.
          expect(emitCompileTimeNativeHeader(lang, { seed, intensity }).content).toBe(out.content);
          if (intensity === "balanced") {
            outputs.add(out.content);
            stems.add(
              lang === "c" ? cTarpitStem(out.content) : lang === "rust" ? rustFnStem(out.content) : goFnStem(out.content),
            );
          }
        }
      }
      expect(outputs.size, `${lang} distinct outputs across seeds`).toBe(SEEDS.length);
      expect(stems.size, `${lang} distinct decoy stems across seeds`).toBe(SEEDS.length);
    }

    // Public C compatibility macro stays, and internal attribute macros do not leak.
    const c = emitCompileTimeNativeHeader("c", { seed: "hdr-stem-seed-0" }).content;
    expect(c).toContain("#ifndef BLA_SHIELD_ANCHOR");
    expect(c).toMatch(/#define BLA_SHIELD_ANCHOR\(x\) \([a-z_][a-z0-9_]*_0\(\(uint32_t\)\(x\), 0\)\)/);
    const guard = /^#ifndef ([A-Z][A-Z0-9_]*_H)$/m.exec(c)?.[1];
    expect(guard).toBeTruthy();
    expect(c).toContain(`#endif /* ${guard} */`);
    const keep = /^#define ([A-Z][A-Z0-9_]*_KEEP) __attribute__\(\(used\)\)$/m.exec(c)?.[1];
    expect(keep).toBeTruthy();
    expect(c).toContain(`#undef ${keep}`);

    // REA MAX_RUSTC_HASHES capacity trip preserved (>64 distinct /rustc/<40-hex>/ in Rust).
    const rs = emitCompileTimeNativeHeader("rust", { seed: "hdr-stem-seed-0" }).content;
    const rustcHashes = new Set([...rs.matchAll(/\/rustc\/([0-9a-f]{40})\//g)].map((m) => m[1]!));
    expect(rustcHashes.size).toBeGreaterThan(64);
  });

  const cCompilers = ["cc", "clang", "gcc"].filter((cmd) => hasTool(cmd));
  it.skipIf(cCompilers.length === 0)(
    "compiles and runs C11 (double-include + mixed-seed include) with BLA_SHIELD_ANCHOR under -Wall -Wextra -Werror",
    () => {
      for (const cc of cCompilers) {
        for (const seed of [SEEDS[0]!, SEEDS[7]!, SEEDS[23]!]) {
          const dir = scratch();
          const header = emitCompileTimeNativeHeader("c", { seed, intensity: "balanced" });
          writeFileSync(join(dir, header.filename), header.content);
          const main = join(dir, "main.c");
          writeFileSync(
            main,
            [
              '#include "bla_shield.h"',
              '#include "bla_shield.h"',
              "#include <stdio.h>",
              "int main(void) {",
              "    uint32_t a = BLA_SHIELD_ANCHOR(7);",
              "    uint32_t b = BLA_SHIELD_ANCHOR(7);",
              "    if (a != b) return 1;",
              '    printf("%u\\n", (unsigned)a);',
              "    return 0;",
              "}",
              "",
            ].join("\n"),
          );
          for (const opt of ["-O0", "-O2"]) {
            const bin = join(dir, `app-${opt.slice(1)}${EXE}`);
            execFileSync(cc, ["-std=c11", "-Wall", "-Wextra", "-Werror", opt, main, "-o", bin], {
              stdio: "pipe",
            });
            const ran = spawnSync(bin, [], { encoding: "utf8" });
            expect(ran.status, `${cc} ${seed} ${opt}: ${ran.error?.message ?? ran.stderr}`).toBe(0);
            expect(ran.stdout.trim()).toMatch(/^\d+$/);
          }

          // Object-file symbol table carries the seed-derived stem and no fixed tell.
          const obj = join(dir, "main.o");
          execFileSync(cc, ["-std=c11", "-O0", "-c", main, "-o", obj], { stdio: "pipe" });
          const nm = spawnSync("nm", [obj], { encoding: "utf8" });
          if (nm.status === 0) {
            const syms = nm.stdout;
            for (const forbidden of ["enclave_tarpit", "enclave_keep_", "BLA_SHIELD", "shadow_heap_slots"]) {
              expect(syms.includes(forbidden), `symbol table contains ${forbidden}`).toBe(false);
            }
            expect(syms).toContain(cTarpitStem(header.content));
          }
        }
      }

      // Two differently-seeded headers in one TU: distinct static symbols, no macro redefinition.
      const dir = scratch();
      const a = emitCompileTimeNativeHeader("c", { seed: "mixed-a" });
      const b = emitCompileTimeNativeHeader("c", { seed: "mixed-b" });
      writeFileSync(join(dir, "hdr_a.h"), a.content);
      writeFileSync(join(dir, "hdr_b.h"), b.content);
      const mixed = join(dir, "mixed.c");
      writeFileSync(
        mixed,
        '#include "hdr_a.h"\n#include "hdr_b.h"\nint main(void) { return BLA_SHIELD_ANCHOR(3) != BLA_SHIELD_ANCHOR(3); }\n',
      );
      const mixedBin = join(dir, `mixed${EXE}`);
      execFileSync(cCompilers[0]!, ["-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", mixed, "-o", mixedBin], {
        stdio: "pipe",
      });
      expect(spawnSync(mixedBin, []).status).toBe(0);
    },
    90_000,
  );

  const cxxCompilers = ["c++", "clang++", "g++"].filter((cmd) => hasTool(cmd));
  it.skipIf(cxxCompilers.length === 0)("compiles cleanly as C++17 (extern \"C\" linkage preserved)", () => {
    const dir = scratch();
    const header = emitCompileTimeNativeHeader("c", { seed: "cxx-seed", intensity: "balanced" });
    writeFileSync(join(dir, header.filename), header.content);
    const main = join(dir, "main.cpp");
    writeFileSync(
      main,
      '#include "bla_shield.h"\nint main() { return BLA_SHIELD_ANCHOR(11) != BLA_SHIELD_ANCHOR(11); }\n',
    );
    const bin = join(dir, `app-cxx${EXE}`);
    execFileSync(cxxCompilers[0]!, ["-std=c++17", "-Wall", "-Wextra", "-Werror", "-O2", main, "-o", bin], {
      stdio: "pipe",
    });
    expect(spawnSync(bin, []).status).toBe(0);
  });

  it.skipIf(!hasTool("rustc"))("compiles warning-clean with rustc -D warnings and runs deterministically", () => {
    for (const seed of [SEEDS[1]!, SEEDS[13]!]) {
      const dir = scratch();
      const header = emitCompileTimeNativeHeader("rust", { seed, intensity: "balanced" });
      writeFileSync(join(dir, header.filename), header.content);
      execFileSync(
        "rustc",
        ["--edition", "2021", "--crate-type", "lib", "-D", "warnings", "--out-dir", dir, join(dir, header.filename)],
        { stdio: "pipe" },
      );
      const stem = rustFnStem(header.content);
      const main = join(dir, "main.rs");
      writeFileSync(
        main,
        [
          "mod bla_shield;",
          "fn main() {",
          `    let a = bla_shield::${stem}_0(7, 0);`,
          `    let b = bla_shield::${stem}_0(7, 0);`,
          "    assert_eq!(a, b);",
          '    println!("{a}");',
          "}",
          "",
        ].join("\n"),
      );
      const bin = join(dir, `app-rs${EXE}`);
      execFileSync("rustc", ["--edition", "2021", main, "-o", bin], { stdio: "pipe" });
      const ran = spawnSync(bin, [], { encoding: "utf8" });
      expect(ran.status, ran.error?.message ?? ran.stderr).toBe(0);
      expect(ran.stdout.trim()).toMatch(/^\d+$/);
    }
  }, 90_000);

  it.skipIf(!hasTool("go", ["version"]))("passes go vet, builds, and runs deterministically", () => {
    for (const seed of [SEEDS[2]!, SEEDS[19]!]) {
      const dir = scratch();
      const header = emitCompileTimeNativeHeader("go", { seed, intensity: "balanced" });
      writeFileSync(join(dir, header.filename), header.content);
      writeFileSync(join(dir, "go.mod"), "module hdrprobe\n\ngo 1.21\n");
      const stem = goFnStem(header.content);
      writeFileSync(
        join(dir, "main.go"),
        [
          "package main",
          'import "fmt"',
          "func main() {",
          `\ta := ${stem}0(uint32(7), 0)`,
          `\tb := ${stem}0(uint32(7), 0)`,
          "\tif a != b { panic(\"non-deterministic\") }",
          "\tfmt.Println(a)",
          "}",
          "",
        ].join("\n"),
      );
      execFileSync("go", ["vet", "./..."], { cwd: dir, stdio: "pipe", timeout: 60_000 });
      const goBin = join(dir, `app-go${EXE}`);
      execFileSync("go", ["build", "-o", goBin, "."], { cwd: dir, stdio: "pipe", timeout: 60_000 });
      const ran = spawnSync(goBin, [], { encoding: "utf8" });
      expect(ran.status, ran.error?.message ?? ran.stderr).toBe(0);
      expect(ran.stdout.trim()).toMatch(/^\d+$/);
    }
  }, 130_000);
});
