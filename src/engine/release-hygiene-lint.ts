import { closeSync, openSync, readSync, statSync } from "node:fs";
import { basename, extname, resolve, sep } from "node:path";
import type { ProtectionIntensity } from "../core/types.js";
import { walkBounded } from "../core/walk.js";

export type ReleaseHygieneLeakKind =
  | "leaked-solution-or-writeup"
  | "leaked-dotenv-secrets"
  | "leaked-private-key"
  | "leaked-debug-symbols"
  | "release-hygiene-scan-truncated"
  | "release-hygiene-unreadable";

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

/**
 * A populated env file is a leak whatever it is called: `.env`, a `.env.<mode>`
 * variant, or the direnv `.envrc` shell file. Templates (`*.example` …) are not
 * secrets and stay out. Both the lint and the walk use this one predicate, so a
 * name added here cannot be linted but never discovered (or the reverse).
 */
function isDotenvCandidateName(lower: string): boolean {
  if (lower === ".env" || lower === ".envrc") return true;
  if (!lower.startsWith(".env.") && !lower.startsWith(".envrc.")) return false;
  return !DOTENV_TEMPLATE_SUFFIXES.some((sfx) => lower.endsWith(sfx));
}

// A real .env is tiny; this cap is only here so a hostile multi-gigabyte .env
// cannot make the scanner allocate without bound. Any file past the cap is
// reported as a truncated scan rather than silently read as "clean".
const DOTENV_SCAN_MAX_BYTES = 256 * 1024;

const CREDENTIAL_URL_ASSIGNMENT =
  /(?:^|\r?\n)\s*(?:export\s+)?[A-Z0-9_]+\s*=\s*["']?[a-z][a-z0-9+.-]*:\/\/([^/\s:@"']*):([^/\s@"']+)@([^\s/"']*)/gi;
const PLACEHOLDER_SECRETS: ReadonlySet<string> = new Set([
  "pass", "passwd", "password", "postgres", "root", "admin", "guest", "changeme",
  "change-me", "change_me", "example", "secret", "test", "dev", "local", "123456", "redacted",
]);

function hasLiteralCredentialUrl(text: string): boolean {
  CREDENTIAL_URL_ASSIGNMENT.lastIndex = 0;
  for (const m of text.matchAll(CREDENTIAL_URL_ASSIGNMENT)) {
    const user = m[1] ?? "";
    const password = m[2] ?? "";
    // `postgres://${DB_USER}:${DB_PASS}@db/app` / `redis://:$REDIS_PASSWORD@host`
    // reference another variable; there is no literal credential on the line.
    if (user.includes("$") || password.includes("$")) continue;
    // Local-dev defaults (`postgres://user:pass@localhost`, `mysql://root:root@127.0.0.1`)
    // are ordinary development config, not a shipped credential.
    if (PLACEHOLDER_SECRETS.has(password.toLowerCase())) continue;
    return true;
  }
  return false;
}

function readBoundedHead(
  filePath: string,
  maxBytes: number,
): { readonly text: string; readonly truncated: boolean; readonly unreadable: boolean } {
  let fd: number | undefined;
  try {
    const stats = statSync(filePath);
    if (!stats.isFile()) {
      // A directory, FIFO or device sitting at a .env / key path cannot be
      // scanned for assignments, and reporting it as clean is the same fail-open
      // as an unreadable file.
      return { text: "", truncated: false, unreadable: true };
    }
    const toRead = Math.min(stats.size, maxBytes);
    const buf = Buffer.alloc(toRead);
    fd = openSync(filePath, "r");
    const n = readSync(fd, buf, 0, toRead, 0);
    return { text: buf.subarray(0, n).toString("utf8"), truncated: stats.size > maxBytes, unreadable: false };
  } catch (error) {
    // "Could not read" is not "empty": a .env / key file that exists in the
    // shipping tree but cannot be read must not be reported as clean. A missing
    // path is a different case — there is nothing there to leak.
    const missing = (error as NodeJS.ErrnoException).code === "ENOENT";
    return { text: "", truncated: false, unreadable: !missing };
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
  /** Candidate files that exist but could not be read, so their contents are unknown. */
  const unreadableFiles: string[] = [];

  if (SOLUTION_FILE_NAMES.has(lower)) {
    findings.push({
      kind: "leaked-solution-or-writeup",
      summary: `Residual solution/writeup file "${name}" allows an RE agent to read answers directly without analyzing the binary`,
    });
  }

  if (isDotenvCandidateName(lower)) {
    const { text, truncated, unreadable } = readBoundedHead(abs, DOTENV_SCAN_MAX_BYTES);
    if (unreadable) unreadableFiles.push(name);
    // `export KEY=…` is ordinary in a `.envrc` (and common in `.env`), so the
    // assignment match allows the shell keyword before the name. A connection
    // URL with an embedded user and password is a secret even when the variable
    // name has no KEY/SECRET/TOKEN word (DATABASE_URL, REDIS_URL, SENTRY_DSN).
    const secretNameAssignment =
      /(?:^|\r?\n)\s*(?:export\s+)?[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PRIVATE|FLAG)[A-Z0-9_]*\s*=\s*\S+/i;
    if (secretNameAssignment.test(text) || hasLiteralCredentialUrl(text)) {
      findings.push({
        kind: "leaked-dotenv-secrets",
        summary: `Dotenv file "${name}" contains populated secret/key/token assignments or credentials embedded in a connection URL inside the target directory`,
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
    const head = readBoundedHead(abs, 4096);
    if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(head.text)) {
      findings.push({
        kind: "leaked-private-key",
        summary: `PEM private key "${name}" is present in the target directory`,
      });
    }
    if (head.unreadable) unreadableFiles.push(name);
    // The key header can sit past the head window (long comment block, PEM
    // chain, or padding). Without this the file reads as clean, which is the
    // same silent-truncation failure the .env branch above already refuses.
    if (head.truncated) {
      findings.push({
        kind: "release-hygiene-scan-truncated",
        summary: `Key file "${name}" is larger than 4096 bytes, so only its first 4096 bytes were scanned for a private-key header; a header past that window would go unreported`,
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

  if (unreadableFiles.length > 0) {
    findings.push({
      kind: "release-hygiene-unreadable",
      summary: `${unreadableFiles.join(", ")} exist(s) in the target directory but could not be read, so its contents were never scanned for leaked secrets`,
    });
  }

  const leakKinds = findings
    .filter(
      (f) =>
        f.kind !== "release-hygiene-scan-truncated" && f.kind !== "release-hygiene-unreadable",
    )
    .map((f) => f.kind);
  const scanTruncated = findings.some((f) => f.kind === "release-hygiene-scan-truncated");
  const unreadable = findings.some((f) => f.kind === "release-hygiene-unreadable");
  // An unreadable candidate is not evidence of a leak, but it is also not evidence
  // of a clean tree: this gate exists to stop shipping populated .env / key files,
  // so "could not read it" must not read as "there is nothing here".
  const shouldRefuseBankrupt = leakKinds.length > 0 || unreadable;
  const oneLineAdvice = leakKinds.length > 0
    ? `Remove leaked release-environment artifact "${name}" (${leakKinds.join(", ")}) from the shipping tree before hardening.`
    : unreadable
      ? `"${name}" exists in the shipping tree but could not be read, so its contents were not scanned; inspect it by hand before release.`
      : scanTruncated
        ? `"${name}" was larger than the scan window, so only part of it was inspected; review it by hand before release.`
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
    // The file cap is reported only here (walk.ts): without it a tree with
    // more candidates than the budget silently drops the tail and a leaked
    // file sorting last reads as a clean tree.
    onTruncated: (gapPath) => {
      walkGaps.push(gapPath);
    },
    accept: (fullPath, name) => {
      const lower = name.toLowerCase();
      const ext = extname(lower);
      if (SOLUTION_FILE_NAMES.has(lower)) return true;
      if (isDotenvCandidateName(lower)) return true;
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
          summary: `Release-hygiene scan of "${abs}" stopped at its depth or file-count limit, or could not read ${walkGaps.length} path(s), so a leaked .env, private key or debug-symbol file below that point would go unreported`,
        },
      ],
      shouldRefuseBankrupt: false,
      oneLineAdvice: `The release-hygiene walk over "${abs}" did not finish (${walkGaps.length} cutoff/unreadable path(s)); inspect the tree by hand before releasing.`,
    });
  }
  return out;
}
