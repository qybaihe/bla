import {
  constants,
  closeSync,
  fstatSync,
  lstatSync,
  openSync,
  opendirSync,
  readSync,
  realpathSync,
} from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";

export interface ReleaseExposureFinding {
  file: string;
  kind: "embedded-source-text" | "unverified-map-reference";
  evidenceBasis: "static-file-observation";
  representation: "standalone-map" | "inline-map" | "reference";
  /** Counts only: source names, content and reference URLs are deliberately omitted. */
  embeddedSourceCount?: number;
  embeddedSourceBytes?: number;
}

export interface ReleaseExposureReport {
  evidenceBasis: "static-file-observation";
  status: "complete" | "partial";
  scope: "local-map-and-js-ts-css-files-only";
  filesInspected: number;
  bytesRead: number;
  findings: ReleaseExposureFinding[];
  limitations: Array<{ file: string; reason: string }>;
  networkAccessed: false;
  targetModified: false;
}

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_TOTAL_BYTES = 32 * 1024 * 1024;
const MAX_MAP_BYTES = 512 * 1024;
const MAX_ENTRIES = 10_000;
const MAX_DEPTH = 16;

function isSameRealPath(path: string): boolean {
  const real = realpathSync(path);
  if (real === path) return true;
  if (process.platform === "darwin") {
    const darwinNormalized = path.replace(/^\/(var|tmp|etc)(\/|$)/, "/private/$1$2");
    return real === darwinNormalized;
  }
  if (process.platform === "win32") {
    let cur = path;
    while (true) {
      if (lstatSync(cur).isSymbolicLink()) return false;
      const parent = dirname(cur);
      if (parent === cur) return true;
      cur = parent;
    }
  }
  return false;
}

/** Read-only bounded inspection of a stable local release tree. */
export function inspectReleaseExposure(
  target: string,
  options: { readonly maxFiles?: number; readonly maxTotalBytes?: number } = {},
): ReleaseExposureReport {
  const root = resolve(target);
  if (!isSameRealPath(root) || lstatSync(root).isSymbolicLink()) {
    throw new Error("Release inspection requires a non-symlink target path and ancestors.");
  }
  // Caller-supplied caps (MCP max_files / max_total_bytes) may only tighten the
  // built-in limits — they never widen them.
  const maxFiles =
    typeof options.maxFiles === "number" &&
    Number.isFinite(options.maxFiles) &&
    options.maxFiles > 0
      ? Math.floor(options.maxFiles)
      : Number.POSITIVE_INFINITY;
  const maxTotalBytes =
    typeof options.maxTotalBytes === "number" &&
    Number.isFinite(options.maxTotalBytes) &&
    options.maxTotalBytes > 0
      ? Math.min(Math.floor(options.maxTotalBytes), MAX_TOTAL_BYTES)
      : MAX_TOTAL_BYTES;
  const report: ReleaseExposureReport = {
    evidenceBasis: "static-file-observation",
    status: "complete",
    scope: "local-map-and-js-ts-css-files-only",
    filesInspected: 0,
    bytesRead: 0,
    findings: [],
    limitations: [],
    networkAccessed: false,
    targetModified: false,
  };
  const label = (path: string) =>
    (relative(root, path) || basename(root)).split(sep).join("/");
  const limit = (path: string, reason: string) => {
    report.status = "partial";
    report.limitations.push({ file: label(path), reason });
  };
  function inspectMap(
    text: string,
    file: string,
    representation: "standalone-map" | "inline-map",
  ) {
    if (Buffer.byteLength(text) > MAX_MAP_BYTES) {
      limit(file, "map-size-limit");
      return;
    }
    let map: unknown;
    try {
      map = JSON.parse(text);
    } catch {
      limit(file, "invalid-source-map-json");
      return;
    }
    let embeddedSourceCount = 0;
    let embeddedSourceBytes = 0;
    let sectionsInspected = 0;
    function observe(value: unknown, depth: number): void {
      if (!value || typeof value !== "object" || Array.isArray(value) ||
          !("version" in value) || value.version !== 3) {
        limit(file, "unsupported-source-map");
        return;
      }
      if (depth > 8) {
        limit(file, "indexed-map-depth-limit");
        return;
      }
      if ("sections" in value) {
        if (!Array.isArray(value.sections)) {
          limit(file, "invalid-indexed-map-sections");
          return;
        }
        let previousLine = -1;
        let previousColumn = -1;
        for (const section of value.sections) {
          if (++sectionsInspected > 1024) {
            limit(file, "indexed-map-section-limit");
            return;
          }
          if (!section || typeof section !== "object" || Array.isArray(section)) {
            limit(file, "invalid-indexed-map-section");
            continue;
          }
          const offset = section.offset;
          if (!offset || typeof offset !== "object" ||
              !Number.isSafeInteger(offset.line) || offset.line < 0 ||
              !Number.isSafeInteger(offset.column) || offset.column < 0 ||
              offset.line < previousLine || (offset.line === previousLine && offset.column < previousColumn)) {
            limit(file, "invalid-indexed-map-offset");
            continue;
          }
          previousLine = offset.line;
          previousColumn = offset.column;
          if ("url" in section) {
            limit(file, "external-indexed-map-not-inspected");
            continue;
          }
          observe(section.map, depth + 1);
        }
        return;
      }
      if (!("sourcesContent" in value) || value.sourcesContent == null) return;
      if (!Array.isArray(value.sourcesContent) ||
          value.sourcesContent.some((item) => item !== null && typeof item !== "string")) {
        limit(file, "invalid-sources-content");
        return;
      }
      for (const source of value.sourcesContent) {
        if (typeof source === "string" && source.length > 0) {
          embeddedSourceCount++;
          embeddedSourceBytes += Buffer.byteLength(source);
        }
      }
    }
    observe(map, 0);
    if (embeddedSourceCount && report.findings.length >= 4096) {
      limit(file, "observation-count-limit");
      return;
    }
    if (embeddedSourceCount) {
      report.findings.push({
        file: label(file),
        kind: "embedded-source-text",
        evidenceBasis: "static-file-observation",
        representation,
        embeddedSourceCount,
        embeddedSourceBytes,
      });
    }
  }
  function inspectFile(path: string) {
    if (!/\.(?:map|[cm]?js|jsx|[cm]?ts|tsx|css)$/i.test(path)) return;
    let fd: number | undefined;
    try {
      if (!isSameRealPath(path)) {
        limit(path, "symlink-not-inspected");
        return;
      }
      fd = openSync(
        path,
        constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
      );
      const stat = fstatSync(fd);
      if (!stat.isFile()) {
        limit(path, "non-regular-file");
        return;
      }
      if (report.filesInspected >= maxFiles) {
        limit(path, "file-count-limit");
        return;
      }
      if (stat.size > MAX_FILE_BYTES || report.bytesRead + stat.size > maxTotalBytes) {
        limit(path, "read-size-limit");
        return;
      }
      const buffer = Buffer.alloc(Math.min(stat.size + 1, maxTotalBytes - report.bytesRead));
      let length = 0;
      while (length < buffer.length) {
        const count = readSync(fd, buffer, length, buffer.length - length, null);
        if (!count) break;
        length += count;
      }
      report.bytesRead += length;
      const after = fstatSync(fd);
      if (length !== stat.size || after.size !== stat.size ||
          after.mtimeMs !== stat.mtimeMs || after.ctimeMs !== stat.ctimeMs) {
        limit(path, "file-changed-during-read");
        return;
      }
      report.filesInspected++;
      const text = buffer.subarray(0, length).toString("utf8");
      if (/\.map$/i.test(path)) {
        inspectMap(text, path, "standalone-map");
        return;
      }
      let markers = 0;
      for (const match of text.matchAll(/(?:\/\/[#@]|\/\*[#@])\s*sourceMappingURL\s*=\s*([^\s*]+)/g)) {
        if (++markers > 128 || report.findings.length >= 4096) {
          limit(path, "observation-count-limit");
          break;
        }
        const ref = match[1]!;
        if (!ref.startsWith("data:")) {
          report.findings.push({
            file: label(path),
            kind: "unverified-map-reference",
            evidenceBasis: "static-file-observation",
            representation: "reference",
          });
          continue;
        }
        const inline = /^data:application\/json(?:;charset=utf-8)?(;base64)?,(.*)$/i.exec(ref);
        if (!inline) {
          limit(path, "unsupported-inline-map-encoding");
          continue;
        }
        if (inline[2]!.length > MAX_MAP_BYTES * 4) {
          limit(path, "inline-map-size-limit");
          continue;
        }
        try {
          const payload = inline[2]!;
          if (inline[1] && (!/^[A-Za-z0-9+/]*={0,2}$/.test(payload) || payload.length % 4 !== 0)) {
            limit(path, "invalid-inline-map-encoding");
            continue;
          }
          inspectMap(
            inline[1] ? Buffer.from(payload, "base64").toString("utf8") : decodeURIComponent(payload),
            path,
            "inline-map",
          );
        } catch {
          limit(path, "invalid-inline-map-encoding");
        }
      }
    } catch {
      limit(path, "unreadable-or-changed-file");
    } finally {
      if (fd !== undefined) closeSync(fd);
    }
  }
  let entries = 0;
  function visit(path: string, depth: number): void {
    if (++entries > MAX_ENTRIES) return;
    try {
      const stat = lstatSync(path);
      if (stat.isSymbolicLink() || !isSameRealPath(path)) {
        limit(path, "symlink-not-inspected");
        return;
      }
      if (!stat.isDirectory()) {
        if (stat.isFile()) inspectFile(path);
        else limit(path, "non-regular-file");
        return;
      }
      if (depth >= MAX_DEPTH) {
        limit(path, "directory-depth-limit");
        return;
      }
      const dir = opendirSync(path);
      try {
        let entry;
        while ((entry = dir.readSync()) !== null) {
          if (entries >= MAX_ENTRIES) {
            limit(path, "entry-count-limit");
            break;
          }
          visit(join(path, entry.name), depth + 1);
        }
      } finally {
        dir.closeSync();
      }
    } catch {
      limit(path, "unreadable-or-changed-path");
    }
  }
  visit(root, 0);
  report.findings.sort((a, b) => a.file.localeCompare(b.file) || a.kind.localeCompare(b.kind));
  report.limitations.sort(
    (a, b) => a.file.localeCompare(b.file) || a.reason.localeCompare(b.reason),
  );
  return report;
}
