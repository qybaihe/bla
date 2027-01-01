import { createHash } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { basename, dirname, join } from "node:path";

/**
 * Electron macOS embedded ASAR integrity (`EnableEmbeddedAsarIntegrityValidation`).
 *
 * Per Electron's public ASAR-integrity specification, a macOS `.app` bundle
 * records the SHA-256 of each archive's JSON header string in
 * `Contents/Info.plist` under:
 *
 *   ElectronAsarIntegrity → "Resources/<name>.asar" → { algorithm: "SHA256", hash: "<hex>" }
 *
 * At launch Electron reads the archive's Pickle-framed header string, hashes
 * those exact bytes, and terminates the app when the digest does not match.
 * Repacking `app.asar` therefore leaves the recorded hash stale, and editing
 * `Info.plist` (for example injecting decoy keys) invalidates the bundle's
 * `_CodeSignature/CodeResources` seal. This module detects both situations so
 * the protection report can name the stale hash and the required re-sign step
 * instead of silently shipping a bundle that aborts on launch.
 */

const MAX_INFO_PLIST_BYTES = 4 * 1024 * 1024;
const ELECTRON_ASAR_INTEGRITY_KEY = "ElectronAsarIntegrity";
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

export interface ElectronAsarIntegrityEntry {
  readonly algorithm: string;
  readonly hash: string;
}

/**
 * SHA-256 of an ASAR archive's JSON header string, matching what Electron
 * validates at runtime: bytes `[16, 16 + jsonStringSize)` of the Pickle-framed
 * header (outer uint32 `4`, uint32 `headerSize`, uint32 `innerPickleSize`,
 * uint32 `jsonStringSize`, then the UTF-8 JSON header).
 */
export function computeAsarHeaderSha256(asarBytes: Buffer): string | undefined {
  if (asarBytes.length < 16) return undefined;
  if (asarBytes.readUInt32LE(0) !== 4) return undefined;
  const headerSize = asarBytes.readUInt32LE(4);
  const innerPickleSize = asarBytes.readUInt32LE(8);
  const jsonStringSize = asarBytes.readUInt32LE(12);
  // Mirror the ASAR reader framing checks: the header boundary is
  // 8 + headerSize, the inner pickle needs its 4-byte length prefix, and the
  // JSON string must fit inside the declared header as well as the buffer.
  if (headerSize < 8 || 8 + headerSize > asarBytes.length) return undefined;
  if (innerPickleSize < 4) return undefined;
  if (jsonStringSize === 0) return undefined;
  if (16 + jsonStringSize > 8 + headerSize) return undefined;
  if (16 + jsonStringSize > asarBytes.length) return undefined;
  return createHash("sha256")
    .update(asarBytes.subarray(16, 16 + jsonStringSize))
    .digest("hex");
}

/**
 * When `filePath` is `<X>.app/Contents/Resources/<name>.asar`, returns the
 * bundle's `Contents/Info.plist` path and the bundle-relative archive key
 * Electron looks up (`Resources/<name>.asar`).
 */
export function resolveElectronAppBundleAsar(
  filePath: string,
): { readonly bundlePath: string; readonly infoPlistPath: string; readonly relativeAsarPath: string } | undefined {
  const normalized = filePath.replace(/\\/g, "/");
  const resourcesDir = dirname(normalized);
  const contentsDir = dirname(resourcesDir);
  const bundlePath = dirname(contentsDir);
  if (
    basename(resourcesDir) !== "Resources" ||
    basename(contentsDir) !== "Contents" ||
    !/\.app$/i.test(basename(bundlePath))
  ) {
    return undefined;
  }
  return {
    bundlePath,
    infoPlistPath: join(contentsDir, "Info.plist"),
    relativeAsarPath: `Resources/${basename(normalized)}`,
  };
}

/** True when `filePath` is `<X>.app/Contents/Info.plist`. */
export function isElectronAppBundleInfoPlist(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, "/");
  if (basename(normalized) !== "Info.plist") return false;
  const contentsDir = dirname(normalized);
  if (basename(contentsDir) !== "Contents") return false;
  return /\.app$/i.test(basename(dirname(contentsDir)));
}

// ---------------------------------------------------------------------------
// Minimal read-only plist readers (XML + bplist00) for ElectronAsarIntegrity.
// ---------------------------------------------------------------------------

/**
 * Numeric character references are attacker-controlled plist text. A code point
 * above U+10FFFF made `String.fromCodePoint` throw RangeError, which escaped
 * the XML parse path and the whole ASAR-integrity inspection. Decode such a
 * reference to the XML replacement character instead, as browsers do.
 */
function decodeCodePoint(value: number): string {
  if (!Number.isInteger(value) || value < 0 || value > 0x10ffff) return "\uFFFD";
  return String.fromCodePoint(value);
}

function decodeXmlEntities(text: string): string {
  return text
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, d: string) => decodeCodePoint(Number(d)))
    .replace(/&#x([0-9a-f]+);/gi, (_, h: string) => decodeCodePoint(parseInt(h, 16)))
    .replace(/&amp;/g, "&");
}

function stripXmlComments(xml: string): string {
  return xml.replace(/<!--[\s\S]*?-->/g, "");
}

/**
 * Reads the immediate `<key>…</key><value>` pairs of the `<dict>` whose opening
 * tag ends at `dictBodyStart`, returning each key with the raw slice of its
 * value element. Nested `<dict>` / `<array>` elements are skipped by depth.
 */
function readXmlDictChildren(
  xml: string,
  dictBodyStart: number,
): { readonly entries: Map<string, string>; readonly end: number } | undefined {
  const entries = new Map<string, string>();
  let cursor = dictBodyStart;
  while (cursor < xml.length) {
    const open = xml.indexOf("<", cursor);
    if (open < 0) return undefined;
    if (xml.startsWith("</dict", open)) {
      const close = xml.indexOf(">", open);
      return close < 0 ? undefined : { entries, end: close + 1 };
    }
    if (xml.startsWith("<key", open)) {
      const keyTagEnd = xml.indexOf(">", open);
      if (keyTagEnd < 0) return undefined;
      const keyClose = xml.indexOf("</key>", keyTagEnd + 1);
      if (keyClose < 0) return undefined;
      const key = decodeXmlEntities(xml.slice(keyTagEnd + 1, keyClose).trim());
      const valueStart = xml.indexOf("<", keyClose + 6);
      if (valueStart < 0) return undefined;
      const valueEnd = skipXmlElement(xml, valueStart);
      if (valueEnd === undefined) return undefined;
      entries.set(key, xml.slice(valueStart, valueEnd));
      cursor = valueEnd;
      continue;
    }
    cursor = open + 1;
  }
  return undefined;
}

function skipXmlElement(xml: string, open: number): number | undefined {
  const tagMatch = /^<([A-Za-z][A-Za-z0-9]*)\b[^>]*?(\/?)>/.exec(xml.slice(open, open + 256));
  if (!tagMatch) return undefined;
  const tag = tagMatch[1]!;
  const tagEnd = open + tagMatch[0].length;
  if (tagMatch[2] === "/") return tagEnd;
  if (tag !== "dict" && tag !== "array") {
    const close = xml.indexOf(`</${tag}>`, tagEnd);
    return close < 0 ? undefined : close + tag.length + 3;
  }
  let depth = 1;
  let cursor = tagEnd;
  const openRe = new RegExp(`<${tag}\\b[^>]*?(/?)>`, "g");
  const closeTag = `</${tag}>`;
  while (cursor < xml.length) {
    const nextOpen = xml.indexOf(`<${tag}`, cursor);
    const nextClose = xml.indexOf(closeTag, cursor);
    if (nextClose < 0) return undefined;
    if (nextOpen >= 0 && nextOpen < nextClose) {
      openRe.lastIndex = nextOpen;
      const m = openRe.exec(xml);
      if (!m) return undefined;
      if (m[1] !== "/") depth++;
      cursor = nextOpen + m[0].length;
      continue;
    }
    depth--;
    cursor = nextClose + closeTag.length;
    if (depth === 0) return cursor;
  }
  return undefined;
}

function readXmlStringElement(element: string | undefined): string | undefined {
  if (element === undefined) return undefined;
  const m = /^<string\b[^>]*>([\s\S]*?)<\/string>$/.exec(element.trim());
  return m ? decodeXmlEntities(m[1]!) : undefined;
}

function parseXmlElectronAsarIntegrity(xml: string): Map<string, ElectronAsarIntegrityEntry> | undefined {
  const clean = stripXmlComments(xml);
  const keyRe = /<key\b[^>]*>\s*ElectronAsarIntegrity\s*<\/key>/g;
  let match: RegExpExecArray | null;
  while ((match = keyRe.exec(clean)) !== null) {
    const valueStart = clean.indexOf("<", match.index + match[0].length);
    if (valueStart < 0 || !clean.startsWith("<dict", valueStart)) continue;
    const openEnd = clean.indexOf(">", valueStart);
    if (openEnd < 0) continue;
    if (clean[openEnd - 1] === "/") return new Map();
    const outer = readXmlDictChildren(clean, openEnd + 1);
    if (!outer) continue;
    const entries = new Map<string, ElectronAsarIntegrityEntry>();
    for (const [archivePath, dictXml] of outer.entries) {
      const innerOpen = dictXml.indexOf(">");
      if (!/^<dict\b/.test(dictXml) || innerOpen < 0) continue;
      const inner = readXmlDictChildren(dictXml, innerOpen + 1);
      if (!inner) continue;
      const algorithm = readXmlStringElement(inner.entries.get("algorithm"));
      const hash = readXmlStringElement(inner.entries.get("hash"));
      if (algorithm !== undefined && hash !== undefined && SHA256_HEX_RE.test(hash)) {
        entries.set(archivePath, { algorithm, hash: hash.toLowerCase() });
      }
    }
    return entries;
  }
  return undefined;
}

function readBplistUint(bytes: Buffer, offset: number, width: number): number | undefined {
  if (width < 1 || width > 8 || offset < 0 || offset + width > bytes.length) return undefined;
  let value = 0;
  for (const byte of bytes.subarray(offset, offset + width)) value = value * 256 + byte;
  return Number.isSafeInteger(value) ? value : undefined;
}

function parseBinaryElectronAsarIntegrity(
  input: Buffer,
): Map<string, ElectronAsarIntegrityEntry> | undefined {
  const trailerStart = input.length - 32;
  if (trailerStart <= 8 || input.subarray(0, 8).toString("ascii") !== "bplist00") {
    return undefined;
  }
  const trailer = input.subarray(trailerStart);
  const offsetWidth = trailer[6]!;
  const refWidth = trailer[7]!;
  const count = readBplistUint(trailer, 8, 8);
  const rootId = readBplistUint(trailer, 16, 8);
  const offsetsStart = readBplistUint(trailer, 24, 8);
  if (
    count === undefined ||
    rootId === undefined ||
    offsetsStart === undefined ||
    offsetWidth < 1 ||
    offsetWidth > 8 ||
    refWidth < 1 ||
    refWidth > 8 ||
    count < 1 ||
    count > 1_000_000 ||
    rootId >= count ||
    offsetsStart <= 8 ||
    offsetsStart + count * offsetWidth > trailerStart
  ) {
    return undefined;
  }
  const objectAt = (id: number): Buffer | undefined => {
    if (id >= count) return undefined;
    const start = readBplistUint(input, offsetsStart + id * offsetWidth, offsetWidth);
    if (start === undefined || start < 8 || start >= offsetsStart) return undefined;
    // Objects are variable-length; bound the slice to the offset table.
    return input.subarray(start, offsetsStart);
  };
  const readString = (id: number): string | undefined => {
    const obj = objectAt(id);
    if (!obj || obj.length < 1) return undefined;
    const type = obj[0]! & 0xf0;
    if (type !== 0x50 && type !== 0x60) return undefined;
    const sized = readBplistSizedCount(obj);
    if (!sized) return undefined;
    const byteLen = type === 0x60 ? sized.count * 2 : sized.count;
    if (sized.dataStart + byteLen > obj.length) return undefined;
    const data = obj.subarray(sized.dataStart, sized.dataStart + byteLen);
    return type === 0x60 ? Buffer.from(data).swap16().toString("utf16le") : data.toString("utf8");
  };
  const readDict = (id: number): Map<string, number> | undefined => {
    const obj = objectAt(id);
    if (!obj || obj.length < 1 || (obj[0]! & 0xf0) !== 0xd0) return undefined;
    const sized = readBplistSizedCount(obj);
    if (!sized || sized.count > 65_536) return undefined;
    const refsEnd = sized.dataStart + sized.count * 2 * refWidth;
    if (refsEnd > obj.length) return undefined;
    const map = new Map<string, number>();
    for (let i = 0; i < sized.count; i++) {
      const keyRef = readBplistUint(obj, sized.dataStart + i * refWidth, refWidth);
      const valRef = readBplistUint(obj, sized.dataStart + (sized.count + i) * refWidth, refWidth);
      if (keyRef === undefined || valRef === undefined) continue;
      const key = readString(keyRef);
      if (key !== undefined) map.set(key, valRef);
    }
    return map;
  };

  const root = readDict(rootId);
  const integrityRef = root?.get(ELECTRON_ASAR_INTEGRITY_KEY);
  if (integrityRef === undefined) return undefined;
  const integrityDict = readDict(integrityRef);
  if (!integrityDict) return undefined;
  const entries = new Map<string, ElectronAsarIntegrityEntry>();
  for (const [archivePath, payloadRef] of integrityDict) {
    const payload = readDict(payloadRef);
    if (!payload) continue;
    const algRef = payload.get("algorithm");
    const hashRef = payload.get("hash");
    const algorithm = algRef !== undefined ? readString(algRef) : undefined;
    const hash = hashRef !== undefined ? readString(hashRef) : undefined;
    if (algorithm !== undefined && hash !== undefined && SHA256_HEX_RE.test(hash)) {
      entries.set(archivePath, { algorithm, hash: hash.toLowerCase() });
    }
  }
  return entries;
}

function readBplistSizedCount(obj: Buffer): { readonly count: number; readonly dataStart: number } | undefined {
  const inline = obj[0]! & 0x0f;
  if (inline < 15) return { count: inline, dataStart: 1 };
  if (obj.length < 2 || (obj[1]! & 0xf0) !== 0x10) return undefined;
  const width = 2 ** (obj[1]! & 0x0f);
  const count = readBplistUint(obj, 2, width);
  return count === undefined ? undefined : { count, dataStart: 2 + width };
}

/**
 * Parses the `ElectronAsarIntegrity` dictionary from an XML or binary plist
 * buffer. Returns `undefined` when the key is absent or the plist cannot be
 * parsed.
 */
export function parseElectronAsarIntegrityFromPlist(
  plistBytes: Buffer,
): Map<string, ElectronAsarIntegrityEntry> | undefined {
  if (plistBytes.length < 8) return undefined;
  if (plistBytes.subarray(0, 6).toString("ascii") === "bplist") {
    try {
      return parseBinaryElectronAsarIntegrity(plistBytes);
    } catch {
      return undefined;
    }
  }
  const utf16BE =
    (plistBytes[0] === 0xfe && plistBytes[1] === 0xff) ||
    (plistBytes[0] === 0x00 && plistBytes[1] === 0x3c);
  const utf16LE =
    (plistBytes[0] === 0xff && plistBytes[1] === 0xfe) ||
    (plistBytes[0] === 0x3c && plistBytes[1] === 0x00);
  if ((utf16BE || utf16LE) && plistBytes.length % 2 !== 0) return undefined;
  const text = (
    utf16BE ? Buffer.from(plistBytes).swap16() : plistBytes
  ).toString(utf16BE || utf16LE ? "utf16le" : "utf8");
  return parseXmlElectronAsarIntegrity(text);
}

function readPlistFileBounded(plistPath: string): Buffer | undefined {
  try {
    const st = statSync(plistPath);
    if (!st.isFile() || st.size > MAX_INFO_PLIST_BYTES) return undefined;
    return readFileSync(plistPath);
  } catch {
    return undefined;
  }
}

/**
 * Inspects the `Info.plist` beside a `.app/Contents/Resources/<name>.asar`
 * input and compares the recorded `ElectronAsarIntegrity` hash against the
 * repacked archive's header SHA-256. Returns `undefined` when the archive is
 * not inside a macOS `.app` bundle or the bundle declares no integrity entry
 * for it.
 */
export function inspectElectronAppAsarIntegrity(
  asarInputPath: string,
  repackedAsar: Buffer,
):
  | {
      readonly infoPlistPath: string;
      readonly relativeAsarPath: string;
      readonly recordedHash: string;
      readonly actualHash: string;
      readonly stale: boolean;
    }
  | undefined {
  const bundle = resolveElectronAppBundleAsar(asarInputPath);
  if (!bundle) return undefined;
  const plistBytes = readPlistFileBounded(bundle.infoPlistPath);
  if (!plistBytes) return undefined;
  const entries = parseElectronAsarIntegrityFromPlist(plistBytes);
  const recorded = entries?.get(bundle.relativeAsarPath);
  if (!recorded || recorded.algorithm.toUpperCase() !== "SHA256") return undefined;
  const actualHash = computeAsarHeaderSha256(repackedAsar);
  if (!actualHash) return undefined;
  return {
    infoPlistPath: bundle.infoPlistPath,
    relativeAsarPath: bundle.relativeAsarPath,
    recordedHash: recorded.hash,
    actualHash,
    stale: recorded.hash !== actualHash,
  };
}

/**
 * True when `plistPath` is `<X>.app/Contents/Info.plist` and declares a
 * non-empty `ElectronAsarIntegrity` table. Such a plist is part of the
 * bundle's ASAR-integrity contract and `_CodeSignature` seal, so the plist
 * shield must leave it byte-exact instead of injecting decoy keys.
 */
export function electronAppInfoPlistCarriesAsarIntegrity(plistPath: string): boolean {
  if (!isElectronAppBundleInfoPlist(plistPath)) return false;
  const plistBytes = readPlistFileBounded(plistPath);
  if (!plistBytes) return false;
  const entries = parseElectronAsarIntegrityFromPlist(plistBytes);
  return entries !== undefined && entries.size > 0;
}
