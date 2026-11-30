import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { generatePythonTarpit } from "../src/shields/tarpit/tarpit-generator.js";
import { PY3, python3 } from "./helpers/python-interpreter.js";

const dirs: string[] = [];

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function peerUnderHashSeed(hashSeed: string): string {
  const result = generatePythonTarpit(new SeededPrng("tarpit-peer-seed"), "balanced", []);
  const slot = result.sharedSlotName;
  if (slot === undefined) throw new Error("expected a Python shared slot name");
  const entry = result.code.match(/^def ([a-z_0-9]+)\(/m)?.[1];
  if (entry === undefined) throw new Error("expected a generated Python function");

  const dir = mkdtempSync(join(tmpdir(), "bla-tarpit-peer-"));
  dirs.push(dir);
  const file = join(dir, "tarpit.py");
  writeFileSync(
    file,
    `${result.code}\n${entry}(0, 0)\nprint("PEER=" + str(${slot}["peer"]))\n`,
    "utf8",
  );

  const run = spawnSync(python3(), [file], {
    encoding: "utf8",
    env: { ...process.env, PYTHONHASHSEED: hashSeed },
  });
  expect(run.status).toBe(0);
  const peer = /PEER=(\d+)/.exec(run.stdout)?.[1];
  if (peer === undefined) throw new Error(`no peer in output: ${run.stdout}\n${run.stderr}`);
  return peer;
}

describe("python tarpit peer determinism", () => {
  it.skipIf(!PY3)(
    "keeps the shared-slot peer stable across Python hash seeds",
    () => {
      expect(peerUnderHashSeed("1")).toBe(peerUnderHashSeed("2"));
    },
    60_000,
  );
});