import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";
import { packAsarBuffer, unpackAsarBuffer } from "../src/shields/formats/asar.js";

/**
 * The ASAR branch rewrites the JavaScript members inside the archive. Nothing
 * executed those members after hardening, so a shield could produce an archive
 * that unpacks cleanly and no longer runs. This is the consumer contract for
 * that path: pack, harden, unpack, execute, compare with the original.
 */
it("keeps a hardened ASAR entry executable with identical output", () => {
  const dir = mkdtempSync(join(tmpdir(), "bla-asar-contract-"));
  try {
    const source = [
      "function quote(units) { return units * 2; }",
      "const table = { alpha: 1, beta: 2 };",
      'console.log(JSON.stringify({ quoted: quote(21), keys: Object.keys(table), text: `n=${quote(2)}` }));',
      "",
    ].join("\n");
    const inputPath = join(dir, "app.asar");
    const outputPath = join(dir, "app.shielded.asar");
    writeFileSync(inputPath, packAsarBuffer([{ relativePath: "main.js", content: Buffer.from(source) }]));

    const run = (code: string): string => {
      const file = join(dir, "run.cjs");
      writeFileSync(file, code);
      return execFileSync(process.execPath, [file], { encoding: "utf8" }).trim();
    };
    const expected = run(source);

    protectTarget({ inputPath, outputPath, intensity: "balanced", seed: "asar-consumer" });
    const members = unpackAsarBuffer(readFileSync(outputPath));
    const entry = members.find((member) => member.relativePath === "main.js");
    expect(entry).toBeDefined();
    const hardened = entry!.content.toString("utf8");
    // Equivalence only proves something if the shield actually rewrote the entry.
    expect(hardened).not.toBe(source);

    expect(run(hardened)).toBe(expected);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});