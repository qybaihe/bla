import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  listSameDirNodeWasmJsLoaderCandidates,
  listSameDirPythonGgufLoaderCandidates,
  listSameDirPythonPycLoaderCandidates,
  listSameDirPythonSafetensorsLoaderCandidates,
  listSameDirPythonSqliteLoaderCandidates,
} from "../src/shields/runtime/sidecar-entangle.js";

/**
 * Auto-discovered same-directory loader candidates are read to decide whether a
 * loader hook may be written into the file. Discovery must never follow a
 * symlink outside the directory or read a non-regular path.
 */

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-loader-candidate-"));
  dirs.push(dir);
  return dir;
}

const canCreateSymlinks = (() => {
  const probe = scratch();
  try {
    writeFileSync(join(probe, "target"), "x", "utf8");
    symlinkSync(join(probe, "target"), join(probe, "link"));
    return true;
  } catch {
    return false;
  }
})();

interface CandidateCase {
  readonly label: string;
  readonly filename: string;
  readonly source: string;
  readonly list: (directory: string) => ReadonlyArray<{ readonly name: string; readonly source: string }>;
}

const CASES: readonly CandidateCase[] = [
  {
    label: "wasm JS",
    filename: "loader.cjs",
    source: "module.exports = 1;\n",
    list: listSameDirNodeWasmJsLoaderCandidates,
  },
  {
    label: "pyc Python",
    filename: "loader.py",
    source: "print('loader')\n",
    list: listSameDirPythonPycLoaderCandidates,
  },
  {
    label: "gguf Python",
    filename: "loader.py",
    source: "print('loader')\n",
    list: listSameDirPythonGgufLoaderCandidates,
  },
  {
    label: "safetensors Python",
    filename: "loader.py",
    source: "print('loader')\n",
    list: listSameDirPythonSafetensorsLoaderCandidates,
  },
  {
    label: "sqlite Python",
    filename: "loader.py",
    source: "print('loader')\n",
    list: listSameDirPythonSqliteLoaderCandidates,
  },
];

describe("sidecar loader candidate discovery skips non-regular paths", () => {
  for (const testCase of CASES) {
    it(`${testCase.label}: still reads a regular candidate`, () => {
      const dir = scratch();
      writeFileSync(join(dir, testCase.filename), testCase.source, "utf8");

      const candidates = testCase.list(dir);
      expect(candidates).toHaveLength(1);
      expect(candidates[0]?.name).toBe(testCase.filename);
      expect(candidates[0]?.source).toBe(testCase.source);
    });

    it(`${testCase.label}: skips a directory named like a candidate`, () => {
      const dir = scratch();
      mkdirSync(join(dir, testCase.filename));

      expect(testCase.list(dir)).toEqual([]);
    });

    it.skipIf(!canCreateSymlinks)(
      `${testCase.label}: does not follow a symlinked candidate outside the directory`,
      () => {
        const dir = scratch();
        const outside = scratch();
        const real = join(outside, testCase.filename);
        writeFileSync(real, testCase.source, "utf8");
        symlinkSync(real, join(dir, testCase.filename));

        expect(testCase.list(dir)).toEqual([]);
      },
    );
  }
});
