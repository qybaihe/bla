import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";
import { protectApplePlistBuffer } from "../src/shields/formats/apple-plist.js";

function bplistWithArrayRoot(): Buffer {
  const header = Buffer.from("bplist00", "ascii");
  const objects = Buffer.concat([
    Buffer.from([0xa1, 0x01]),
    Buffer.from([0x51, 0x61]),
  ]);
  const offsetTableOffset = header.length + objects.length;
  const offsets = Buffer.from([header.length, header.length + 2]);
  const trailer = Buffer.alloc(32);
  trailer[6] = 1;
  trailer[7] = 1;
  trailer.writeBigUInt64BE(2n, 8);
  trailer.writeBigUInt64BE(0n, 16);
  trailer.writeBigUInt64BE(BigInt(offsetTableOffset), 24);
  return Buffer.concat([header, objects, offsets, trailer]);
}

function buildBplist(objects: readonly Buffer[], rootId: number, refWidth: number): Buffer {
  const header = Buffer.from("bplist00", "ascii");
  const body = Buffer.concat(objects);
  const offsetsStart = header.length + body.length;
  const offsetWidth = offsetsStart <= 0xffff ? 2 : 4;
  const offsets = Buffer.alloc(objects.length * offsetWidth);
  let off = header.length;
  objects.forEach((obj, i) => {
    offsets.writeUIntBE(off, i * offsetWidth, offsetWidth);
    off += obj.length;
  });
  const trailer = Buffer.alloc(32);
  trailer[6] = offsetWidth;
  trailer[7] = refWidth;
  trailer.writeBigUInt64BE(BigInt(objects.length), 8);
  trailer.writeBigUInt64BE(BigInt(rootId), 16);
  trailer.writeBigUInt64BE(BigInt(offsetsStart), 24);
  return Buffer.concat([header, body, offsets, trailer]);
}

function bplistWithDeepArrayChain(arrayCount: number): Buffer {
  const objects: Buffer[] = [
    Buffer.from([0xd1, 0x00, 0x01, 0x00, 0x02]), // root dictionary: key 1, value 2
    Buffer.from([0x51, 0x6b]), // "k"
  ];
  const leafId = 2 + arrayCount;
  for (let i = 0; i < arrayCount; i++) {
    const next = i === arrayCount - 1 ? leafId : 2 + i + 1;
    objects.push(Buffer.from([0xa1, (next >> 8) & 0xff, next & 0xff]));
  }
  objects.push(Buffer.from([0x51, 0x78])); // "x"
  return buildBplist(objects, 0, 2);
}

function bplistSharedSubtreeDag(levels: number, fanout: number): Buffer {
  // Root dict -> array chain where every array repeats the same child `fanout`
  // times. Only `levels + 3` objects, but 2^levels paths if not memoized.
  const objects: Buffer[] = [
    Buffer.from([0xd1, 0x01, 0x03]),
    Buffer.from([0x51, 0x6b]),
    Buffer.from([0x51, 0x78]),
  ];
  for (let i = 0; i < levels; i++) {
    const next = i === levels - 1 ? 2 : 3 + i + 1;
    objects.push(Buffer.from([0xa0 | fanout, ...Array(fanout).fill(next)]));
  }
  return buildBplist(objects, 0, 1);
}

const ARRAY_XML_PLIST = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<array>
  <string>a</string>
</array>
</plist>`;

describe("binary Apple plist protection", () => {
  it("refuses a trailer claiming an absent offset table", () => {
    const raw = Buffer.concat([Buffer.from("bplist00"), Buffer.from([0xd0]), Buffer.alloc(32)]);
    expect(() => protectApplePlistBuffer(raw)).toThrow(/invalid offset table or trailer/i);
  });

  it("refuses a binary plist without room for a header and trailer", () => {
    expect(() =>
      protectApplePlistBuffer(Buffer.from("bplist00", "latin1")),
    ).toThrow(/binary Apple property list/i);
  });

  it("names the skip when a binary plist root is not a dictionary", () => {
    const raw = bplistWithArrayRoot();
    const res = protectApplePlistBuffer(raw, { intensity: "balanced", seed: "plist-skip" });
    expect(res.protectionSkipped).toMatch(/root object is not a dictionary/i);
    expect(res.buffer.equals(raw)).toBe(true);
    expect(res.decoyEnclaveEntitlementsAdded).toBe(0);
  });

  it("measures binary plist nesting depth at the exact 128/129 boundary without claiming an XML abort", () => {
    // Root dict (level 1) -> N arrays -> leaf string = depth N + 2.
    const atLimit = protectApplePlistBuffer(bplistWithDeepArrayChain(126), {
      intensity: "balanced",
      seed: "plist-depth",
    });
    expect(atLimit.exceedsBinaryPlistNestingDepth).toBe(false);
    expect(atLimit.triggersBudgetAbort).toBe(false);

    const overLimit = protectApplePlistBuffer(bplistWithDeepArrayChain(127), {
      intensity: "balanced",
      seed: "plist-depth",
    });
    expect(overLimit.exceedsBinaryPlistNestingDepth).toBe(true);
    expect(overLimit.triggersBudgetAbort).toBe(false);

    const shallow = protectApplePlistBuffer(bplistWithDeepArrayChain(10), {
      intensity: "balanced",
      seed: "plist-depth",
    });
    expect(shallow.exceedsBinaryPlistNestingDepth).toBe(false);
  });

  it("evaluates shared-subtree DAGs in O(V + E) without exponential re-walks", () => {
    const dag = bplistSharedSubtreeDag(28, 2);
    expect(dag.length).toBeLessThan(256);
    const start = performance.now();
    const res = protectApplePlistBuffer(dag, { intensity: "balanced", seed: "plist-dag" });
    const elapsed = performance.now() - start;
    expect(elapsed).toBeLessThan(500);
    expect(res.exceedsBinaryPlistNestingDepth).toBe(false);
    expect(res.protectionSkipped).toBeUndefined();

    const deepDag = protectApplePlistBuffer(bplistSharedSubtreeDag(128, 2), {
      intensity: "balanced",
      seed: "plist-deep-dag",
    });
    expect(deepDag.exceedsBinaryPlistNestingDepth).toBe(true);
  });

  it("handles a 20,000-deep linear array chain without call-stack overflow", () => {
    const deep = bplistWithDeepArrayChain(20_000);
    const start = performance.now();
    const res = protectApplePlistBuffer(deep, { intensity: "balanced", seed: "plist-deep-chain" });
    expect(performance.now() - start).toBeLessThan(2_000);
    expect(res.exceedsBinaryPlistNestingDepth).toBe(true);
    expect(res.triggersBudgetAbort).toBe(false);
    expect(res.decoyEnclaveEntitlementsAdded).toBeGreaterThan(0);
  });

  it("terminates on cyclic container references and still measures non-dictionary roots", () => {
    // Root dict (0) -> key (1), array (2); array (2) references root dict (0) and leaf (3).
    const cyclic = buildBplist(
      [
        Buffer.from([0xd1, 0x01, 0x02]),
        Buffer.from([0x51, 0x6b]),
        Buffer.from([0xa2, 0x00, 0x03]),
        Buffer.from([0x51, 0x78]),
      ],
      0,
      1,
    );
    const cyclicRes = protectApplePlistBuffer(cyclic, { intensity: "balanced", seed: "plist-cycle" });
    expect(cyclicRes.exceedsBinaryPlistNestingDepth).toBe(false);
    expect(cyclicRes.protectionSkipped).toBeUndefined();

    const arrayObjects = [Buffer.from([0xa1, 0x00, 0x01])];
    for (let i = 1; i < 200; i++) {
      const next = i + 1;
      arrayObjects.push(Buffer.from([0xa1, (next >> 8) & 0xff, next & 0xff]));
    }
    arrayObjects.push(Buffer.from([0x51, 0x78]));
    const deepArrayRoot = buildBplist(arrayObjects, 0, 2);
    const skipped = protectApplePlistBuffer(deepArrayRoot, { intensity: "balanced", seed: "plist-arr-root" });
    expect(skipped.protectionSkipped).toMatch(/root object is not a dictionary/i);
    expect(skipped.exceedsBinaryPlistNestingDepth).toBe(true);
    expect(skipped.buffer.equals(deepArrayRoot)).toBe(true);
  });

  it("names the skip when an XML plist root is not a dictionary", () => {
    const res = protectApplePlistBuffer(Buffer.from(ARRAY_XML_PLIST, "utf8"), {
      intensity: "balanced",
      seed: "plist-skip",
    });
    expect(res.protectionSkipped).toMatch(/root element is not a <dict>/i);
    expect(res.decoyEnclaveEntitlementsAdded).toBe(0);
  });

  it("does not report planted decoys or patched sections when the plist was skipped", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-plist-skip-"));
    try {
      const inputPath = join(dir, "input.plist");
      writeFileSync(inputPath, bplistWithArrayRoot());
      const res = protectTarget({
        inputPath,
        outputPath: join(dir, "out.plist"),
        intensity: "balanced",
        seed: "plist-skip",
      });
      expect(res.protectionSkipped).toMatch(/root object is not a dictionary/i);
      expect(res.metrics.decoyFunctionsInjected).toBe(0);
      expect(res.metrics.binarySectionsPatched).toBe(0);
      expect(res.counteredReaVectors).not.toContain("apple-plist-budget");
      expect(readFileSync(join(dir, "out.plist")).equals(readFileSync(inputPath))).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});