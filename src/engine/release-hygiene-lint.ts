import { closeSync, openSync, readSync, statSync } from "node:fs";
import { basename, extname, resolve, sep } from "node:path";
import type { ProtectionIntensity } from "../core/types.js";
import { walkBounded } from "../core/walk.js";

export type ReleaseHygieneLeakKind =
  | "leaked-solution-or-writeup"
  | "leaked-dotenv-secrets"
  | "leaked-private-key"
  | "leaked-debug-symbols"
  | "release-hygiene-scan-truncated";

export interface ReleaseHygieneFinding {
  readonly kind: ReleaseHygieneLeakKind;
  readonly summary: string;
}

export interface ReleaseHygieneFileReport {
  readonly path: string;
  readonly findings: readonly ReleaseHygieneFinding[];
  readonly shouldRefuseBankrupt: boolean;
  readonly oneLineAdvice: string;
}

const SKIP_DIRS: ReadonlySet<string> = new Set([
  ".git",
  ".hg",
  ".svn",
  "node_modules",
  ".bla-protected",
  "__pycache__",
]);

const SOLUTION_FILE_NAMES: ReadonlySet<string> = new Set([
  "solution.txt",
  "solution.md",
  "answers.txt",
  "answers.md",
  "writeup.txt",
  "writeup.md",
]);

const PRIVATE_KEY_EXACT_NAMES: ReadonlySet<string> = new Set([
  "id_rsa",
  "id_dsa",
  "id_ecdsa",
  "id_ed25519",
]);

const DOTENV_TEMPLATE_SUFFIXES = [".example", ".sample", ".template", ".dist"];

// A real .env is tiny; this cap is only here so a hostile multi-gigabyte .env
// cannot make the scanner allocate without bound. Any file past the cap is
// reported as a truncated scan rather than silently read as "clean".
const DOTENV_SCAN_MAX_BYTES = 256 * 1024;

function readBoundedHead(
  filePath: string,
  maxBytes: number,
): { readonly text: string; readonly truncated: boolean } {
  let fd: number | undefined;
  try {
    const size = statSync(filePath).size;
    const toRead = Math.min(size, maxBytes);
    const buf = Buffer.alloc(toRead);
    fd = openSync(filePath, "r");
    const n = readSync(fd, buf, 0, toRead, 0);
    return { text: buf.subarray(0, n).toString("utf8"), truncated: size > maxBytes };
  } catch {
    return { text: "", truncated: false };
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        /* ignore */
      }
    }
  }
}

function readBoundedHeadUtf8(filePath: string, maxBytes = 4096): string {
  return readBoundedHead(filePath, maxBytes).text;
}

export function intensityEnforcesReleaseHygieneRefusal(
  intensity: ProtectionIntensity,
): boolean {
  return intensity === "bankrupt" || intensity === "maximum";
}

export function releaseHygieneRefuseMessage(
  report: ReleaseHygieneFileReport,
  filePath = report.path,
): string {
  const kinds = report.findings
    .filter((f) => f.kind !== "release-hygiene-scan-truncated")
    .map((f) => f.kind)
    .join(", ");
  return (
    `Refusing bankrupt/maximum harden on leaked release environment artifact ${filePath} (${kinds}). ` +
    `Autonomous RE agents routinely bypass binary obfuscation by reading residual SOLUTION/writeup notes, ` +
    `.env credentials, private keys, or unstripped .pdb/.dSYM/.dwp debug databases in the shipping directory. ` +
    `Purge the file from the release bundle before hardening (or pass allowReleaseHygieneLeak: true in lab harnesses).`
  );
}

export function lintReleaseHygieneFile(filePath: string): ReleaseHygieneFileReport {
  const abs = resolve(filePath);
  const name = basename(abs);
  const lower = name.toLowerCase();
  const ext = extname(lower);
  const normalizedSegments = abs.split(sep);
  const findings: ReleaseHygieneFinding[] = [];

  if (SOLUTION_FILE_NAMES.has(lower)) {
    findings.push({
      kind: "leaked-solution-or-writeup",
      summary: `Residual solution/writeup file "${name}" allows an RE agent to read answers directly without analyzing the binary`,
    });
  }

  if (
    lower === ".env" ||
    (lower.startsWith(".env.") &&
      !DOTENV_TEMPLATE_SUFFIXES.some((sfx) => lower.endsWith(sfx)))
  ) {
    const { text, truncated } = readBoundedHead(abs, DOTENV_SCAN_MAX_BYTES);
    if (/(?:^|\r?\n)\s*[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PRIVATE|FLAG)[A-Z0-9_]*\s*=\s*\S+/i.test(text)) {
      findings.push({
        kind: "leaked-dotenv-secrets",
        summary: `Dotenv file "${name}" contains populated secret/key/token assignments inside the target directory`,
      });
    }
    if (truncated) {
      findings.push({
        kind: "release-hygiene-scan-truncated",
        summary: `Dotenv file "${name}" is larger than ${DOTENV_SCAN_MAX_BYTES} bytes, so only the first ${DOTENV_SCAN_MAX_BYTES} bytes were scanned for secret assignments; a later assignment could go unreported`,
      });
    }
  }

  if (PRIVATE_KEY_EXACT_NAMES.has(lower)) {
    findings.push({
      kind: "leaked-private-key",
      summary: `SSH private key file "${name}" is present in the target directory`,
    });
  } else if (ext === ".pem" || ext === ".key" || ext === ".p8") {
    const head = readBoundedHeadUtf8(abs, 4096);
    if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(head)) {
      findings.push({
        kind: "leaked-private-key",
        summary: `PEM private key "${name}" is present in the target directory`,
      });
    }
  }

  if (
    ext === ".pdb" ||
    ext === ".dwp" ||
    normalizedSegments.some((seg) => seg.toLowerCase().endsWith(".dsym"))
  ) {
    findings.push({
      kind: "leaked-debug-symbols",
      summary: `Unstripped native debug symbol artifact "${name}" exposes full function/type names to Ghidra/IDA/REA`,
    });
  }

  const leakKinds = findings
    .filter((f) => f.kind !== "release-hygiene-scan-truncated")
    .map((f) => f.kind);
  const scanTruncated = findings.some((f) => f.kind === "release-hygiene-scan-truncated");
  const shouldRefuseBankrupt = leakKinds.length > 0;
  const oneLineAdvice = shouldRefuseBankrupt
    ? `Remove leaked release-environment artifact "${name}" (${leakKinds.join(", ")}) from the shipping tree before hardening.`
    : scanTruncated
      ? `Dotenv file "${name}" exceeded the ${DOTENV_SCAN_MAX_BYTES}-byte scan window; inspect it by hand before release.`
      : "No release-hygiene leaks detected.";

  return {
    path: abs,
    findings,
    shouldRefuseBankrupt,
    oneLineAdvice,
  };
}

export function discoverAndLintReleaseHygiene(
  targetPath: string,
): ReleaseHygieneFileReport[] {
  const abs = resolve(targetPath);
  let st;
  try {
    st = statSync(abs);
  } catch {
    return [];
  }

  if (st.isFile()) {
    const single = lintReleaseHygieneFile(abs);
    return single.findings.length > 0 ? [single] : [];
  }
  if (!st.isDirectory()) return [];

  // A cutoff or an unreadable directory is a coverage gap, not a clean tree.
  const walkGaps: string[] = [];
  const candidateFiles = walkBounded(abs, {
    maxDepth: 8,
    maxFiles: 4096,
    skipDirs: SKIP_DIRS,
    sortEntries: true,
    onError: (gapPath) => {
      walkGaps.push(gapPath);
    },
    accept: (fullPath, name) => {
      const lower = name.toLowerCase();
      const ext = extname(lower);
      if (SOLUTION_FILE_NAMES.has(lower)) return true;
      if (lower === ".env" || lower.startsWith(".env.")) return true;
      if (PRIVATE_KEY_EXACT_NAMES.has(lower)) return true;
      if (ext === ".pem" || ext === ".key" || ext === ".p8") return true;
      if (ext === ".pdb" || ext === ".dwp") return true;
      if (fullPath.toLowerCase().includes(".dsym")) return true;
      return false;
    },
  });

  const out: ReleaseHygieneFileReport[] = [];
  for (const file of candidateFiles) {
    const r = lintReleaseHygieneFile(file);
    if (r.findings.length > 0) {
      out.push(r);
    }
  }
  if (walkGaps.length > 0) {
    // The inventory stopped early: a leaked .env, key or debug-symbol file below
    // the cutoff was never linted, so "no leaks" must not be reported for it.
    out.push({
      path: abs,
      findings: [
        {
          kind: "release-hygiene-scan-truncated",
          summary: `Release-hygiene scan of "${abs}" stopped at its depth limit or could not read ${walkGaps.length} directories, so a leaked .env, private key or debug-symbol file below that point would go unreported`,
        },
      ],
      shouldRefuseBankrupt: false,
      oneLineAdvice: `The release-hygiene walk over "${abs}" did not finish (${walkGaps.length} directories cut off); inspect the tree by hand before releasing.`,
    });
  }
  return out;
}
