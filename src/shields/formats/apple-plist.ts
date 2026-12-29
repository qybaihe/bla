import { SeededPrng } from "../../core/prng.js";
import type { ProtectionIntensity } from "../../core/types.js";
import { buildCanaryAndDiagnosticPayloads } from "../deception/format-payloads.js";

export const REA_MAX_BINARY_PLIST_NESTING_DEPTH = 128;

/** Value shape `buildPlistEntries` writes for the enclave attestation authority. */
const APPLE_ENCLAVE_AUTHORITY_VALUE_PREFIX = "com.apple.security.secure-enclave.ring0.";

type PlistOptions = { readonly intensity?: ProtectionIntensity; readonly seed?: string | number };
type PlistEntry = readonly [key: string, value: string | number];

interface PlistShieldStats {
  readonly decoyEnclaveEntitlementsAdded: number;
  readonly canaryTokensEmbedded: number;
  readonly diagnosticsEmbedded: number;
  readonly exceedsBinaryPlistNestingDepth: boolean;
}

export interface ApplePlistShieldResult extends PlistShieldStats {
  readonly xmlPlist: string;
  readonly triggersInternalSubsetBudgetAbort: boolean;
  /** Set when the document's root is not a dictionary, so no entitlement was planted. */
  readonly protectionSkipped?: string;
}

function buildPlistEntries(options: PlistOptions) {
  const prng = new SeededPrng(options.seed ?? "bla-apple-plist-v1");
  const tag = prng.hex(4);
  const { canary, diagnostics } = buildCanaryAndDiagnosticPayloads(prng, options.intensity ?? "balanced");
  const endpoints = canary.ambiguousCredentialUrls.slice(0, 4);
  const diagnosticEntries = diagnostics.diagnosticsInjected.slice(0, 4);
  const entries: PlistEntry[] = [
    ["BLAEnclaveAttestationAuthority", `${APPLE_ENCLAVE_AUTHORITY_VALUE_PREFIX}${tag}`],
    ["BLAEnclaveVsockDelegationCID", 16],
    ...canary.syntheticCanaryTokens.map((token, i): PlistEntry => [`BLACanaryCredential_${i}`, token]),
    ...endpoints.map((url, i): PlistEntry => [`BLATransportEndpoint_${i}`, url]),
    ...diagnosticEntries.map((d, i): PlistEntry =>
      [`BLASystemDiagnostic_${i}`, `[${d.errorClass}] (${d.systemCode}) ${d.diagnosticMessage}`]),
  ];
  return {
    entries,
    stats: {
      decoyEnclaveEntitlementsAdded: entries.length,
      canaryTokensEmbedded: canary.syntheticCanaryTokens.length,
      diagnosticsEmbedded: diagnosticEntries.length,
      exceedsBinaryPlistNestingDepth: false,
    },
  };
}

/**
 * Structural recognition of the enclave entitlement set {@link buildPlistEntries}
 * plants: the attestation authority (with its entitlement-shaped value), the vsock
 * delegation CID, and at least one canary credential, transport endpoint and system
 * diagnostic.
 *
 * A plist that merely carries `BLA*`-named keys is a self-assertion — the same class
 * of spoof fixed for WASM custom sections in `wasmEnclaveShieldIsStructural` — so the
 * audit requires the composition a real protect run writes instead of a key count.
 * This is a floor, not a proof: a forger who copies the whole composition has in fact
 * planted the same decoys.
 *
 * Works on either representation: the XML text, or the latin1 object region of a
 * binary plist (`bplist00`), where keys and values are plain string objects.
 */
export function isApplePlistEnclaveShield(textView: string): boolean {
  return (
    textView.includes("BLAEnclaveAttestationAuthority") &&
    textView.includes(APPLE_ENCLAVE_AUTHORITY_VALUE_PREFIX) &&
    textView.includes("BLAEnclaveVsockDelegationCID") &&
    /BLACanaryCredential_\d+/.test(textView) &&
    /BLATransportEndpoint_\d+/.test(textView) &&
    /BLASystemDiagnostic_\d+/.test(textView)
  );
}

const EMPTY_STATS: PlistShieldStats = {
  decoyEnclaveEntitlementsAdded: 0,
  canaryTokensEmbedded: 0,
  diagnosticsEmbedded: 0,
  exceedsBinaryPlistNestingDepth: false,
};

function reservePlistKey(key: string, keys: Set<string>): string {
  let candidate = key;
  for (let suffix = 1; keys.has(candidate); suffix++) candidate = `${key}_${suffix}`;
  keys.add(candidate);
  return candidate;
}

function escapeXml(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

const PLIST_DOCTYPE = '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">';
// Treat comments, CDATA, processing instructions, and the entire DOCTYPE as single
// tokens so embedded markup cannot affect the element stack.
const XML_MARKUP = /<!--[^]*?-->|<!\[CDATA\[[^]*?\]\]>|<\?[^]*?\?>|<!DOCTYPE(?:<!--[^]*?-->|"[^"]*"|'[^']*'|\[(?:<!--[^]*?-->|"[^"]*"|'[^']*'|[^"'\]])*\]|[^>"'\[])*>|<\/?[A-Za-z_][\w:.-]*(?:"[^"]*"|'[^']*'|[^<>"'])*>/g;

const PREDEFINED_XML_ENTITIES = new Set(["amp", "lt", "gt", "quot", "apos"]);
const ENTITY_REF = /&([A-Za-z_:][\w:.-]*|#x[\da-fA-F]+|#\d+);/g;
const CUSTOM_ENTITY_IN_TAG = /&([A-Za-z_:][\w:.-]*);/g;
const MAX_PLIST_INTERNAL_ENTITIES = 16;
const MAX_PLIST_ENTITY_VALUE_BYTES = 4 * 1024;
const MAX_PLIST_ENTITY_NESTING = 4;
const MAX_PLIST_EXPANDED_XML_BYTES = 256 * 1024;

/**
 * Extract the raw `[...]` internal subset of a `<!DOCTYPE ...>` token matched by
 * {@link XML_MARKUP}, skipping quoted identifiers and comments so `[` inside a
 * system/public literal is not mistaken for a subset.
 */
function readDoctypeInternalSubset(tag: string): string | undefined {
  const end = tag.length - 1;
  let i = "<!DOCTYPE".length;
  const skipQuotedOrComment = (at: number): number => {
    const ch = tag[at]!;
    if (ch === '"' || ch === "'") {
      const close = tag.indexOf(ch, at + 1);
      return close < 0 || close >= end ? -1 : close + 1;
    }
    if (tag.startsWith("<!--", at)) {
      const close = tag.indexOf("-->", at + 4);
      return close < 0 || close + 3 > end ? -1 : close + 3;
    }
    return at;
  };
  while (i < end) {
    const next = skipQuotedOrComment(i);
    if (next < 0) return undefined;
    if (next !== i) {
      i = next;
      continue;
    }
    if (tag[i] !== "[") {
      i++;
      continue;
    }
    const open = i + 1;
    i = open;
    while (i < end) {
      const innerNext = skipQuotedOrComment(i);
      if (innerNext < 0) return undefined;
      if (innerNext !== i) {
        i = innerNext;
        continue;
      }
      if (tag[i] === "]") {
        return tag.slice(i + 1, end).trim() === "" ? tag.slice(open, i) : undefined;
      }
      i++;
    }
    return undefined;
  }
  return undefined;
}

/**
 * Expand bounded internal text entities in element character data so the
 * DOCTYPE can still be normalized to the subset-free {@link PLIST_DOCTYPE}
 * that Apple's plist parser accepts. External/parameter/DTD declarations,
 * recursive or undefined entities, attribute references, and expansion bombs
 * are refused so the caller can leave the input byte-exact with a skip reason.
 */
function expandPlistInternalSubset(
  xml: string,
  subset: string,
): { readonly ok: true; readonly xml: string } | { readonly ok: false; readonly reason: string } {
  const entities = new Map<string, string>();
  let at = 0;
  while (at < subset.length) {
    const ws = /^\s+/.exec(subset.slice(at));
    if (ws) {
      at += ws[0].length;
      continue;
    }
    if (subset.startsWith("<!--", at)) {
      const close = subset.indexOf("-->", at + 4);
      if (close < 0) {
        return { ok: false, reason: "XML plist DOCTYPE internal subset has an unterminated comment" };
      }
      at = close + 3;
      continue;
    }
    if (at >= subset.length) break;
    const decl = /^<!ENTITY\s+([A-Za-z_:][\w:.-]*)\s+(?:"([^"]*)"|'([^']*)')\s*>/.exec(subset.slice(at));
    if (!decl) {
      return {
        ok: false,
        reason: "XML plist DOCTYPE internal subset declares external, parameter, or unsupported DTD entities",
      };
    }
    const [, name, doubleQuoted, singleQuoted] = decl;
    const value = (doubleQuoted ?? singleQuoted)!;
    if (
      entities.size >= MAX_PLIST_INTERNAL_ENTITIES ||
      PREDEFINED_XML_ENTITIES.has(name!) ||
      entities.has(name!) ||
      value.length > MAX_PLIST_ENTITY_VALUE_BYTES ||
      value.includes("<")
    ) {
      return {
        ok: false,
        reason: "XML plist DOCTYPE internal entity declarations exceed safety limits or redefine an entity",
      };
    }
    entities.set(name!, value);
    at += decl[0].length;
  }

  const resolved = new Map<string, string>();
  const resolving = new Set<string>();
  const resolveEntity = (name: string, depth: number): string | undefined => {
    const cached = resolved.get(name);
    if (cached !== undefined) return cached;
    if (resolving.has(name) || depth > MAX_PLIST_ENTITY_NESTING) return undefined;
    const raw = entities.get(name);
    if (raw === undefined) return undefined;
    resolving.add(name);
    let out = "";
    let last = 0;
    for (const match of raw.matchAll(ENTITY_REF)) {
      out += raw.slice(last, match.index);
      const ref = match[1]!;
      if (ref.startsWith("#") || PREDEFINED_XML_ENTITIES.has(ref)) {
        out += match[0];
      } else {
        const nested = resolveEntity(ref, depth + 1);
        if (nested === undefined) {
          resolving.delete(name);
          return undefined;
        }
        out += nested;
      }
      if (out.length > MAX_PLIST_ENTITY_VALUE_BYTES) {
        resolving.delete(name);
        return undefined;
      }
      last = match.index + match[0].length;
    }
    out += raw.slice(last);
    resolving.delete(name);
    if (out.length > MAX_PLIST_ENTITY_VALUE_BYTES) return undefined;
    resolved.set(name, out);
    return out;
  };
  for (const name of entities.keys()) {
    if (resolveEntity(name, 1) === undefined) {
      return {
        ok: false,
        reason: "XML plist DOCTYPE internal entities are recursive, undefined, or exceed expansion limits",
      };
    }
  }

  let out = "";
  let cursor = 0;
  const appendText = (text: string): boolean => {
    let last = 0;
    for (const match of text.matchAll(ENTITY_REF)) {
      out += text.slice(last, match.index);
      const ref = match[1]!;
      if (ref.startsWith("#") || PREDEFINED_XML_ENTITIES.has(ref)) {
        out += match[0];
      } else {
        const value = resolved.get(ref);
        if (value === undefined) return false;
        out += value;
      }
      if (out.length > MAX_PLIST_EXPANDED_XML_BYTES) return false;
      last = match.index + match[0].length;
    }
    out += text.slice(last);
    return out.length <= MAX_PLIST_EXPANDED_XML_BYTES;
  };

  for (const match of xml.matchAll(XML_MARKUP)) {
    if (!appendText(xml.slice(cursor, match.index))) {
      return {
        ok: false,
        reason: "XML plist internal entity expansion is undefined or exceeds the expanded size limit",
      };
    }
    const [tag] = match;
    const isPassive =
      tag.startsWith("<!--") ||
      tag.startsWith("<![CDATA[") ||
      tag.startsWith("<?") ||
      tag.startsWith("<!DOCTYPE");
    if (!isPassive) {
      for (const refMatch of tag.matchAll(CUSTOM_ENTITY_IN_TAG)) {
        if (!PREDEFINED_XML_ENTITIES.has(refMatch[1]!)) {
          return {
            ok: false,
            reason: "XML plist references internal entities inside element markup or attributes",
          };
        }
      }
    }
    out += tag;
    if (out.length > MAX_PLIST_EXPANDED_XML_BYTES) {
      return { ok: false, reason: "XML plist internal entity expansion exceeds the expanded size limit" };
    }
    cursor = match.index + tag.length;
  }
  if (!appendText(xml.slice(cursor))) {
    return {
      ok: false,
      reason: "XML plist internal entity expansion is undefined or exceeds the expanded size limit",
    };
  }
  return { ok: true, xml: out };
}

function decodePlistXmlKey(text: string): string {
  return text.replace(/<!\[CDATA\[([^]*?)\]\]>|<!--[^]*?-->|<\?[^]*?\?>|&(#x[\da-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g,
    (_match, cdata: string | undefined, entity: string | undefined) => {
      if (cdata !== undefined) return cdata;
      if (entity === undefined) return "";
      const named: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
      if (!entity.startsWith("#")) return named[entity]!;
      const code = entity.startsWith("#x") ? Number.parseInt(entity.slice(2), 16) : Number(entity.slice(1));
      return code <= 0x10ffff ? String.fromCodePoint(code) : "";
    },
  );
}

export function protectAppleXmlPlist(rawXml: string, options: PlistOptions = {}): ApplePlistShieldResult {
  let xml = rawXml.replace(/^\uFEFF/, "").trim();
  const subsets: string[] = [];
  for (const match of xml.matchAll(XML_MARKUP)) {
    if (!match[0].startsWith("<!DOCTYPE")) continue;
    const subset = readDoctypeInternalSubset(match[0]);
    if (subset !== undefined && subset.replace(/<!--[^]*?-->/g, "").trim() !== "") {
      subsets.push(subset);
    }
  }
  if (subsets.length > 0) {
    if (subsets.length > 1) {
      return {
        xmlPlist: rawXml,
        triggersInternalSubsetBudgetAbort: false,
        ...EMPTY_STATS,
        protectionSkipped: "XML plist declares multiple DOCTYPE internal subsets",
      };
    }
    const expanded = expandPlistInternalSubset(xml, subsets[0]!);
    if (!expanded.ok) {
      return {
        xmlPlist: rawXml,
        triggersInternalSubsetBudgetAbort: false,
        ...EMPTY_STATS,
        protectionSkipped: expanded.reason,
      };
    }
    xml = expanded.xml;
  }

  const stack: string[] = [];
  const keys = new Set<string>();
  let sawPlist = false;
  let doctype: { start: number; end: number } | undefined;
  let rootDict: { start: number; end: number } | undefined;
  let keyStart = 0;
  for (const match of xml.matchAll(XML_MARKUP)) {
    const [tag] = match;
    const start = match.index;
    const end = start + tag.length;
    if (tag.startsWith("<!DOCTYPE")) {
      doctype = { start, end };
      continue;
    }
    const element = /^<(\/?)([\w:.-]+)/.exec(tag);
    if (!element) continue;
    const [, close, name] = element;
    const depth = stack.length;
    const inPlist = stack[0] === "plist";
    const inRootDict = inPlist && stack[1] === "dict";
    if (close) {
      if (stack.pop() !== name) throw new Error("Invalid XML Apple property list: mismatched elements");
      if (depth === 3 && inRootDict && name === "key") {
        keys.add(decodePlistXmlKey(xml.slice(keyStart, start)));
      }
      if (depth === 2 && inRootDict) rootDict = { start, end: start };
    } else {
      if (depth === 0 && name === "plist") sawPlist = true;
      if (depth === 2 && inRootDict && name === "key") keyStart = end;
      if (!tag.endsWith("/>")) stack.push(name!);
      else if (depth === 1 && inPlist && name === "dict") rootDict = { start, end };
    }
  }
  if (!sawPlist || stack.length !== 0) throw new Error("Invalid XML Apple property list: expected a complete <plist> document");

  if (!rootDict) {
    // Skipped: the root is not a <dict>. Return the input byte-for-byte —
    // DOCTYPE rewriting and internal-subset expansion above must not leak into
    // a plist the report says was not protected (the binary path does the same).
    return {
      xmlPlist: rawXml,
      triggersInternalSubsetBudgetAbort: false,
      ...EMPTY_STATS,
      protectionSkipped: "XML plist root element is not a <dict>",
    };
  }
  let stats = EMPTY_STATS;
  {
    const additions = buildPlistEntries(options);
    stats = additions.stats;
    const entries = additions.entries.map(([key, value]) => {
      const name = reservePlistKey(key, keys);
      const element = typeof value === "string" ? `<string>${escapeXml(value)}</string>` : `<integer>${value}</integer>`;
      return `  <key>${name}</key>\n  ${element}\n`;
    }).join("");
    const insert = rootDict.start === rootDict.end ? `\n${entries}` : `<dict>\n${entries}</dict>`;
    xml = xml.slice(0, rootDict.start) + insert + xml.slice(rootDict.end);
  }
  if (doctype) {
    xml = xml.slice(0, doctype.start) + PLIST_DOCTYPE + xml.slice(doctype.end);
  } else {
    const declarationEnd = xml.startsWith("<?xml") ? xml.indexOf("?>") + 2 : 0;
    xml = `${xml.slice(0, declarationEnd)}\n${PLIST_DOCTYPE}\n${xml.slice(declarationEnd)}`.trim();
  }
  return {
    xmlPlist: xml,
    triggersInternalSubsetBudgetAbort: false,
    ...stats,
  };
}

const BPLIST_HEADER = Buffer.from("bplist00", "ascii");
const BPLIST_TRAILER_BYTES = 32;

function invalidBinaryPlist(reason: string): never {
  throw new Error(`Invalid binary Apple property list: ${reason}`);
}

function readPlistUInt(bytes: Buffer, offset: number, width: number): number {
  if (width < 1 || width > 8 || offset < 0 || offset + width > bytes.length) {
    return invalidBinaryPlist("invalid integer bounds");
  }
  let value = 0;
  for (const byte of bytes.subarray(offset, offset + width)) value = value * 256 + byte;
  if (!Number.isSafeInteger(value)) return invalidBinaryPlist("integer exceeds supported range");
  return value;
}

function plistUIntWidth(value: number): number {
  if (value <= 0xff) return 1;
  if (value <= 0xffff) return 2;
  return value <= 0xffffffff ? 4 : 8;
}

function writePlistUInt(bytes: Buffer, value: number, offset: number, width: number): void {
  if (width === 8) bytes.writeBigUInt64BE(BigInt(value), offset);
  else bytes.writeUIntBE(value, offset, width);
}

function encodePlistInteger(value: number): Buffer {
  const width = plistUIntWidth(value);
  const encoded = Buffer.alloc(1 + width);
  encoded[0] = 0x10 | Math.log2(width);
  writePlistUInt(encoded, value, 1, width);
  return encoded;
}

function encodePlistSizedObject(type: number, size: number, data: Buffer): Buffer {
  return size < 15
    ? Buffer.concat([Buffer.from([type | size]), data])
    : Buffer.concat([Buffer.from([type | 15]), encodePlistInteger(size), data]);
}

function readPlistObjectSize(object: Buffer): { count: number; dataStart: number } {
  const count = object[0]! & 15;
  if (count < 15) return { count, dataStart: 1 };
  if (object.length < 2 || (object[1]! & 0xf0) !== 0x10) {
    return invalidBinaryPlist("missing object length");
  }
  const width = 2 ** (object[1]! & 15);
  return { count: readPlistUInt(object, 2, width), dataStart: 2 + width };
}

function readBplistReferences(object: Buffer, width: number, objectCount: number, dictionary: boolean): number[] {
  const { count, dataStart } = readPlistObjectSize(object);
  const references = count * (dictionary ? 2 : 1);
  if (references > (object.length - dataStart) / width) {
    return invalidBinaryPlist("truncated collection references");
  }
  return Array.from({ length: references }, (_, i) => {
    const ref = readPlistUInt(object, dataStart + i * width, width);
    if (ref >= objectCount) return invalidBinaryPlist("collection reference is out of bounds");
    return ref;
  });
}

function encodeBplistReferences(type: number, references: readonly number[], width: number): Buffer {
  const data = Buffer.alloc(references.length * width);
  references.forEach((ref, i) => writePlistUInt(data, ref, i * width, width));
  return encodePlistSizedObject(type, type === 0xd0 ? references.length / 2 : references.length, data);
}

function readBplistKey(object: Buffer): string {
  const type = object[0]! & 0xf0;
  const { count, dataStart } = readPlistObjectSize(object);
  const byteCount = type === 0x60 ? count * 2 : count;
  if (byteCount > object.length - dataStart) return invalidBinaryPlist("truncated dictionary key");
  const data = object.subarray(dataStart, dataStart + byteCount);
  if (type === 0x60) return Buffer.from(data).swap16().toString("utf16le");
  if (type === 0x50 || type === 0x70) return data.toString("utf8");
  return invalidBinaryPlist("dictionary key is not a string");
}

function encodeBplistString(value: string): Buffer {
  if (/^[\x00-\x7f]*$/.test(value)) {
    return encodePlistSizedObject(0x50, value.length, Buffer.from(value, "ascii"));
  }
  return encodePlistSizedObject(0x60, value.length, Buffer.from(value, "utf16le").swap16());
}

/**
 * Iterative DFS measuring object-graph nesting depth (root = 1, scalar leaf = 1).
 * Memoizes completed depths so shared-subtree DAGs run in O(V + E), guards cycles
 * with the active-stack `visiting` set, and exits as soon as any path exceeds
 * {@link REA_MAX_BINARY_PLIST_NESTING_DEPTH} without using the JS call stack.
 */
function bplistExceedsNestingDepth(
  objects: readonly Buffer[],
  rootId: number,
  refWidth: number,
): boolean {
  interface DepthFrame {
    readonly id: number;
    readonly refs: readonly number[];
    index: number;
    maxChild: number;
  }
  const memo = new Map<number, number>();
  const visiting = new Set<number>();
  const stack: DepthFrame[] = [];
  const visit = (id: number): number | undefined => {
    const cached = memo.get(id);
    if (cached !== undefined) return cached;
    const object = objects[id];
    if (!object) return 0;
    const type = object[0]! & 0xf0;
    if (type < 0xa0 || type > 0xd0) {
      memo.set(id, 1);
      return 1;
    }
    const refs = readBplistReferences(object, refWidth, objects.length, type === 0xd0);
    visiting.add(id);
    stack.push({ id, refs, index: 0, maxChild: 0 });
    return undefined;
  };
  if (visit(rootId) !== undefined) return false;
  while (stack.length > 0) {
    const frame = stack[stack.length - 1]!;
    if (frame.index < frame.refs.length) {
      const child = frame.refs[frame.index++]!;
      if (visiting.has(child)) continue;
      const childDepth = visit(child);
      if (childDepth !== undefined) {
        frame.maxChild = Math.max(frame.maxChild, childDepth);
      }
      continue;
    }
    const depth = 1 + frame.maxChild;
    memo.set(frame.id, depth);
    visiting.delete(frame.id);
    stack.pop();
    if (depth > REA_MAX_BINARY_PLIST_NESTING_DEPTH) return true;
    const parent = stack[stack.length - 1];
    if (parent) parent.maxChild = Math.max(parent.maxChild, depth);
  }
  return false;
}

function protectBinaryPlist(
  input: Buffer,
  options: PlistOptions,
): { buffer: Buffer; stats: PlistShieldStats; protectionSkipped?: string } {
  const trailerStart = input.length - BPLIST_TRAILER_BYTES;
  if (trailerStart <= BPLIST_HEADER.length || !input.subarray(0, 8).equals(BPLIST_HEADER)) {
    return invalidBinaryPlist("expected bplist00 header, object table, and trailer");
  }
  const trailer = input.subarray(trailerStart);
  const offsetWidth = trailer[6]!;
  const refWidth = trailer[7]!;
  const count = readPlistUInt(trailer, 8, 8);
  const rootId = readPlistUInt(trailer, 16, 8);
  const offsetsStart = readPlistUInt(trailer, 24, 8);
  if (offsetWidth < 1 || offsetWidth > 8 || refWidth < 1 || refWidth > 8 ||
      count < 1 || rootId >= count || offsetsStart <= BPLIST_HEADER.length ||
      offsetsStart > trailerStart || count !== (trailerStart - offsetsStart) / offsetWidth ||
      count >= 256 ** refWidth || offsetsStart >= 256 ** offsetWidth) {
    return invalidBinaryPlist("invalid offset table or trailer");
  }
  const offsets = Array.from({ length: count }, (_, i) =>
    readPlistUInt(input, offsetsStart + i * offsetWidth, offsetWidth),
  );
  const sortedOffsets = [...offsets].sort((a, b) => a - b);
  if (sortedOffsets[0]! < 8 || sortedOffsets.at(-1)! >= offsetsStart) {
    return invalidBinaryPlist("object offset is out of bounds");
  }
  const ends = new Map<number, number>();
  sortedOffsets.forEach((offset, i) => {
    const next = sortedOffsets[i + 1] ?? offsetsStart;
    if (next === offset) return invalidBinaryPlist("duplicate object offsets");
    ends.set(offset, next);
  });
  const objects = offsets.map((offset) => input.subarray(offset, ends.get(offset)!));
  const exceedsNestingDepth = bplistExceedsNestingDepth(objects, rootId, refWidth);
  const root = objects[rootId]!;
  if ((root[0]! & 0xf0) !== 0xd0) {
    return {
      buffer: input,
      stats: { ...EMPTY_STATS, exceedsBinaryPlistNestingDepth: exceedsNestingDepth },
      protectionSkipped: "binary plist root object is not a dictionary",
    };
  }
  const rootReferences = readBplistReferences(root, refWidth, count, true);
  const oldCount = rootReferences.length / 2;
  const keyRefs = rootReferences.slice(0, oldCount);
  const valueRefs = rootReferences.slice(oldCount);
  const keys = new Set(keyRefs.map((ref) => readBplistKey(objects[ref]!)));

  const { entries, stats } = buildPlistEntries(options);
  const newRefWidth = Math.max(refWidth, plistUIntWidth(count + entries.length * 2));
  for (const [key, value] of entries) {
    keyRefs.push(objects.length);
    objects.push(encodeBplistString(reservePlistKey(key, keys)));
    valueRefs.push(objects.length);
    objects.push(typeof value === "string" ? encodeBplistString(value) : encodePlistInteger(value));
  }

  // Object IDs stay fixed. When the reference width grows, rewrite every
  // reference-bearing object and copy scalar encodings byte for byte.
  for (let i = 0; i < count; i++) {
    if (i === rootId) continue;
    const object = objects[i]!;
    const type = object[0]! & 0xf0;
    if (type >= 0xa0 && type <= 0xd0) {
      const refs = readBplistReferences(object, refWidth, count, type === 0xd0);
      if (newRefWidth !== refWidth) objects[i] = encodeBplistReferences(type, refs, newRefWidth);
    }
  }
  objects[rootId] = encodeBplistReferences(0xd0, [...keyRefs, ...valueRefs], newRefWidth);

  let tableStart = BPLIST_HEADER.length;
  const newOffsets = objects.map((object) => {
    const offset = tableStart;
    tableStart += object.length;
    return offset;
  });
  const newOffsetWidth = plistUIntWidth(tableStart);
  const table = Buffer.alloc(newOffsets.length * newOffsetWidth);
  newOffsets.forEach((offset, i) => writePlistUInt(table, offset, i * newOffsetWidth, newOffsetWidth));
  const newTrailer = Buffer.from(trailer);
  newTrailer[6] = newOffsetWidth;
  newTrailer[7] = newRefWidth;
  newTrailer.writeBigUInt64BE(BigInt(objects.length), 8);
  newTrailer.writeBigUInt64BE(BigInt(rootId), 16);
  newTrailer.writeBigUInt64BE(BigInt(tableStart), 24);
  return {
    buffer: Buffer.concat([BPLIST_HEADER, ...objects, table, newTrailer]),
    stats: { ...stats, exceedsBinaryPlistNestingDepth: exceedsNestingDepth },
  };
}

export function protectApplePlistBuffer(rawBuffer: Buffer, options: PlistOptions = {}): PlistShieldStats & {
  readonly buffer: Buffer;
  readonly triggersBudgetAbort: boolean;
  readonly protectionSkipped?: string;
} {
  if (rawBuffer.subarray(0, 6).toString("ascii") === "bplist") {
    const { buffer, stats, protectionSkipped } = protectBinaryPlist(rawBuffer, options);
    return {
      buffer,
      triggersBudgetAbort: false,
      ...stats,
      ...(protectionSkipped ? { protectionSkipped } : {}),
    };
  }
  const utf16BE = rawBuffer[0] === 0xfe && rawBuffer[1] === 0xff ||
    rawBuffer[0] === 0 && rawBuffer[1] === 0x3c;
  const utf16LE = rawBuffer[0] === 0xff && rawBuffer[1] === 0xfe ||
    rawBuffer[0] === 0x3c && rawBuffer[1] === 0;
  const encoding = utf16BE || utf16LE ? "utf16le" : "utf8";
  if (encoding === "utf16le" && rawBuffer.length % 2 !== 0) {
    throw new Error("Invalid XML Apple property list: truncated UTF-16 code unit");
  }
  const xml = (utf16BE ? Buffer.from(rawBuffer).swap16() : rawBuffer).toString(encoding);
  const { xmlPlist, triggersInternalSubsetBudgetAbort, ...stats } = protectAppleXmlPlist(xml, options);
  if (stats.protectionSkipped !== undefined) {
    // Skipped: hand back the caller's bytes untouched (encoding, BOM, DOCTYPE
    // and whitespace included), matching the binary skip path.
    return { buffer: rawBuffer, triggersBudgetAbort: false, ...stats };
  }
  const encoded = Buffer.from(encoding === "utf16le" ? `\uFEFF${xmlPlist}` : xmlPlist, encoding);
  return { buffer: utf16BE ? encoded.swap16() : encoded, triggersBudgetAbort: triggersInternalSubsetBudgetAbort, ...stats };
}
