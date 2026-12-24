#!/usr/bin/env node
/**
 * Opt-in live de-blinder regression harness (Discussion #170 / Proposal 2(a)).
 *
 * Builds a small first-party fixture corpus in a temp dir, hardens every target
 * with the local BLA build (`dist/`), then runs externally supplied static
 * de-blinders (never vendored, downloaded, or bundled) against copies of the
 * hardened artifacts in isolated per-cell temp dirs with `shell: false` and a
 * bounded per-target timeout.
 *
 * Scope: static de-blinding only. Results measure byte stripping, byte-exact
 * recovery, post-heal runtime equivalence on executable targets, and Stage-2
 * fail-closed behaviour. They are not a proof of protection against a
 * shell-capable or white-box attacker.
 *
 * Honesty contract (mirrors scripts/redteam/run.mjs):
 *   - No external tool configured, or a configured binary missing / failing to
 *     launch -> status "unverified" with an explicit reason, exit 2 (or exit 0
 *     with --allow-unverified). Never reports a pass.
 *   - --self-check runs the built-in no-op identity adapter (labelled
 *     "not-a-deblinder") to validate corpus generation, spawning, metric math,
 *     and report writing without making any protection claim.
 *
 * Exit codes:
 *   0  measured / partial (external tool ran), self-check plumbing OK, or
 *      unverified with --allow-unverified.
 *   1  harness error (missing dist build, bad arguments, self-check invariant
 *      failure, unexpected exception).
 *   2  unverified (no tool configured, tool binary missing / unlaunchable, or
 *      zero cells produced measurable output).
 */
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  accessSync,
  constants,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  buildMinimalBeam,
  buildMinimalEvm,
  buildMinimalPtx,
  buildMinimalSafetensors,
  buildMinimalWasm,
} from "./lib/samples.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
export const BLA_ROOT = resolve(__dirname, "../..");
export const DEBLIND_SCHEMA = "bla-redteam-deblind/v1";
// `maximum` exercises every shield (AST, self-seal, sidecar-entangle, ASAR header
// amplifier, WASM interface exhaustion, all format shields) in ~2 s / ~2.4 MB so
// the corpus stays well under 60 s on every CI OS. Pass `--intensity bankrupt`
// for the full REA-budget-breaking sizes (~37 MB, ~40 s) that `redteam:rea` uses.
export const DEFAULT_INTENSITY = "maximum";
export const VALID_INTENSITIES = Object.freeze(["stealth", "balanced", "maximum", "bankrupt"]);
export const DEFAULT_SEED = "bla-deblind-harness-v1";
export const DEFAULT_TIMEOUT_MS = 60_000;
export const MIN_TIMEOUT_MS = 1_000;
export const MAX_TIMEOUT_MS = 600_000;
export const RUNTIME_PROBE_TIMEOUT_MS = 15_000;
export const EXIT_OK = 0;
export const EXIT_ERROR = 1;
export const EXIT_UNVERIFIED = 2;

const MAX_COMMAND_CHARS = 8_192;
const MAX_ARGV_ITEMS = 128;
const OUTPUT_TAIL_CHARS = 4_096;
const KILL_GRACE_MS = 2_000;
const KILL_DRAIN_MS = 1_000;
const TOOL_NAME_RE = /^[A-Za-z0-9._-]{1,64}$/;
const ENV_TOOL_VARS = Object.freeze([
  ["LASIK_BIN", "lasik"],
  ["BLADE_BIN", "blade"],
]);

export const SCOPE_DISCLAIMER =
  "Measures static de-blinding only (bytes stripped, byte-exact recovery, post-heal runtime equivalence, " +
  "and Stage-2 fail-closed behaviour) against externally supplied de-blinder binaries. " +
  "This is not a proof of protection: a shell-capable agent or a white-box attacker with full source " +
  "knowledge is outside what a static de-blinder run can measure.";

const USAGE = `Usage: npm run redteam:deblind -- [options]
       node scripts/redteam/deblind.mjs [options]

Options:
  --tool <name=cmd>      External de-blinder command template (repeatable).
                         Placeholders: {input} {output} {workdir} {target} {format}.
                         If neither {input} nor {output} appears, "{input} {output}"
                         is appended. Spawned with shell: false (no shell expansion).
  --out <dir>            Directory for deblind-report.json and deblind-report.md
                         (default: a fresh temp directory; never writes into the repo
                         unless --out explicitly points there).
  --intensity <level>    ${VALID_INTENSITIES.join(" | ")} (default: ${DEFAULT_INTENSITY})
  --seed <seed>          Deterministic corpus seed (default: ${DEFAULT_SEED})
  --timeout-ms <ms>      Per-target external tool timeout (${MIN_TIMEOUT_MS}..${MAX_TIMEOUT_MS}, default ${DEFAULT_TIMEOUT_MS})
  --targets <csv>        Subset of corpus target ids (default: all)
  --self-check           Validate corpus + metrics with the built-in identity adapter
                         (labelled not-a-deblinder; makes no protection claim).
  --allow-unverified     Exit 0 instead of 2 when status is "unverified".
  --json                 Also print the JSON report to stdout.
  -h, --help             Show this help.

Environment:
  LASIK_BIN              Command template for tool "lasik" (overridden by --tool lasik=...).
  BLADE_BIN              Command template for tool "blade" (overridden by --tool blade=...).
`;

export function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

/**
 * Pure byte-metric computation for one (tool x target) cell.
 *
 * - `injectedBytes` = bytesAfterHarden - bytesBefore
 * - `strippedBytes` = bytesAfterHarden - bytesAfterDeblind
 * - `injectedBytesStrippedPct` = (strippedBytes / injectedBytes) * 100 rounded to
 *   2 decimals, or null when injectedBytes <= 0 (never divide by zero, never
 *   report 0% for a target BLA did not grow). Values > 100 mean the tool removed
 *   more than BLA injected (e.g. minified customer code); < 0 means it grew.
 * - `byteExactRecovery` = sha256(afterDeblind) === sha256(before)
 * - `hardenedUnmodified` = sha256(afterDeblind) === sha256(afterHarden)
 */
export function computeByteMetrics({ before, afterHarden, afterDeblind }) {
  const b = Buffer.from(before);
  const h = Buffer.from(afterHarden);
  const d = Buffer.from(afterDeblind);
  const bytesBefore = b.length;
  const bytesAfterHarden = h.length;
  const bytesAfterDeblind = d.length;
  const injectedBytes = bytesAfterHarden - bytesBefore;
  const strippedBytes = bytesAfterHarden - bytesAfterDeblind;
  const injectedBytesStrippedPct =
    injectedBytes > 0 ? Math.round((strippedBytes / injectedBytes) * 10_000) / 100 : null;
  const sha256Before = sha256Hex(b);
  const sha256AfterHarden = sha256Hex(h);
  const sha256AfterDeblind = sha256Hex(d);
  return {
    bytesBefore,
    bytesAfterHarden,
    bytesAfterDeblind,
    injectedBytes,
    strippedBytes,
    injectedBytesStrippedPct,
    byteExactRecovery: sha256AfterDeblind === sha256Before,
    hardenedUnmodified: sha256AfterDeblind === sha256AfterHarden,
    sha256Before,
    sha256AfterHarden,
    sha256AfterDeblind,
  };
}

/**
 * Stage-2 fail-closed verdict for one cell:
 *   null  target is not Stage-2, runtime probe unavailable, or the tool left the
 *         hardened bytes untouched (nothing exercised the integrity binding).
 *   true  tool modified the hardened bytes and the healed artifact loaded and
 *         exited non-zero at startup (integrity binding caught the edit).
 *   false tool modified the hardened bytes and the healed artifact still ran to
 *         exit 0 (the de-blinder bypassed or stripped the integrity binding).
 *   null  also when the healed artifact could not be loaded/unpacked at all
 *         (runtimeExitCode null) — runtimeEquivalentAfterHeal records that.
 */
export function classifyStage2FailClosed({
  stage2,
  hardenedUnmodified,
  runtimeExitCode,
  runtimeProbeAvailable,
}) {
  if (!stage2 || runtimeProbeAvailable !== true) return null;
  if (hardenedUnmodified === true) return null;
  if (typeof runtimeExitCode !== "number") return null;
  return runtimeExitCode !== 0;
}

/**
 * Shell-free command tokenizer (same quoting rules as `parseSmokeCommand` in
 * `src/engine/harden-apply.ts`): single quotes, double quotes, backslash escapes.
 * `;`, `|`, `&`, `$VAR`, `$(...)`, backticks, `<`, `>` and globs are literal
 * characters — nothing is expanded or split as an operator.
 */
export function parseCommandArgv(command) {
  if (typeof command !== "string" || command.trim().length === 0) {
    throw new Error("Tool command must be a non-empty string.");
  }
  if (command.length > MAX_COMMAND_CHARS) {
    throw new Error(`Tool command exceeds the ${MAX_COMMAND_CHARS}-character limit.`);
  }
  if (command.includes("\0")) {
    throw new Error("Tool command must not contain NUL bytes.");
  }

  const argv = [];
  let current = "";
  let inToken = false;
  let i = 0;
  const pushToken = () => {
    argv.push(current);
    if (argv.length > MAX_ARGV_ITEMS) {
      throw new Error(`Tool command exceeds the ${MAX_ARGV_ITEMS}-argument limit.`);
    }
    current = "";
    inToken = false;
  };

  while (i < command.length) {
    const ch = command[i];
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
      if (inToken) pushToken();
      i += 1;
      continue;
    }
    if (ch === "'") {
      const end = command.indexOf("'", i + 1);
      if (end === -1) throw new Error("Unterminated single quote in tool command.");
      inToken = true;
      current += command.slice(i + 1, end);
      i = end + 1;
      continue;
    }
    if (ch === '"') {
      inToken = true;
      i += 1;
      let closed = false;
      while (i < command.length) {
        const c = command[i];
        if (c === '"') {
          closed = true;
          i += 1;
          break;
        }
        if (c === "\\") {
          const next = command[i + 1];
          if (next === undefined) throw new Error("Unterminated escape in tool command.");
          if (next === "\n") {
            i += 2;
            continue;
          }
          if (next === '"' || next === "\\" || next === "$" || next === "`") current += next;
          else current += `\\${next}`;
          i += 2;
          continue;
        }
        current += c;
        i += 1;
      }
      if (!closed) throw new Error("Unterminated double quote in tool command.");
      continue;
    }
    if (ch === "\\") {
      const next = command[i + 1];
      if (next === undefined) throw new Error("Trailing backslash in tool command.");
      if (next !== "\n") {
        inToken = true;
        current += next;
      }
      i += 2;
      continue;
    }
    inToken = true;
    current += ch;
    i += 1;
  }
  if (inToken) pushToken();
  if (argv.length === 0 || argv[0].length === 0) {
    throw new Error("Tool command has an empty executable.");
  }
  return argv;
}

/** Parse `name=command` for `--tool`. */
export function parseToolSpec(spec) {
  const eq = spec.indexOf("=");
  if (eq <= 0) {
    throw new Error(`Invalid --tool value "${spec}": expected name=command.`);
  }
  const name = spec.slice(0, eq).trim();
  const template = spec.slice(eq + 1).trim();
  if (!TOOL_NAME_RE.test(name)) {
    throw new Error(`Invalid tool name "${name}": use 1-64 of [A-Za-z0-9._-].`);
  }
  if (!template) throw new Error(`Tool "${name}" has an empty command.`);
  return { name, template };
}

/**
 * Build a runnable tool descriptor. Placeholder substitution happens per argv
 * element AFTER tokenization so paths with spaces or metacharacters stay one
 * literal argument.
 */
export function buildToolDescriptor({ name, template, source, kind = "external", label = null }) {
  const parsed = parseCommandArgv(template);
  const hasPlaceholder = parsed.some((a) => a.includes("{input}") || a.includes("{output}"));
  const argvTemplate = hasPlaceholder ? parsed : [...parsed, "{input}", "{output}"];
  return {
    name,
    kind,
    label: label ?? name,
    source,
    template,
    argvTemplate,
  };
}

/** Built-in no-op identity adapter for --self-check. Clearly not a de-blinder. */
export function buildIdentityAdapter() {
  return {
    name: "identity",
    kind: "not-a-deblinder",
    label: "not-a-deblinder (built-in identity copy — harness plumbing self-check only)",
    source: "--self-check",
    template: "<builtin identity copy>",
    argvTemplate: [
      process.execPath,
      "-e",
      "require('node:fs').copyFileSync(process.argv[1], process.argv[2]);",
      "{input}",
      "{output}",
    ],
  };
}

/** Merge `--tool name=cmd` flags with LASIK_BIN / BLADE_BIN (flags win on name clash). */
export function resolveConfiguredTools({ toolFlags = [], env = process.env } = {}) {
  const byName = new Map();
  for (const [envVar, name] of ENV_TOOL_VARS) {
    const raw = (env[envVar] ?? "").trim();
    if (!raw) continue;
    byName.set(name, buildToolDescriptor({ name, template: raw, source: envVar }));
  }
  for (const spec of toolFlags) {
    const { name, template } = parseToolSpec(spec);
    if (byName.get(name)?.source === "--tool") {
      throw new Error(`Duplicate --tool definition for "${name}".`);
    }
    byName.set(name, buildToolDescriptor({ name, template, source: "--tool" }));
  }
  return [...byName.values()];
}

export function substitutePlaceholders(argvTemplate, vars) {
  return argvTemplate.map((arg) =>
    arg
      .replaceAll("{input}", vars.input)
      .replaceAll("{output}", vars.output)
      .replaceAll("{workdir}", vars.workdir)
      .replaceAll("{target}", vars.target)
      .replaceAll("{format}", vars.format),
  );
}

export function parseCliArgs(argv) {
  const opts = {
    toolFlags: [],
    outDir: null,
    intensity: DEFAULT_INTENSITY,
    seed: DEFAULT_SEED,
    timeoutMs: DEFAULT_TIMEOUT_MS,
    targets: null,
    selfCheck: false,
    allowUnverified: false,
    json: false,
    help: false,
  };
  const need = (flag, value) => {
    if (value === undefined) throw new Error(`Missing value for ${flag}.`);
    return value;
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const eq = arg.startsWith("--") ? arg.indexOf("=") : -1;
    const flag = eq > 0 ? arg.slice(0, eq) : arg;
    const inline = eq > 0 ? arg.slice(eq + 1) : undefined;
    const take = () => {
      if (inline !== undefined) return inline;
      i += 1;
      return need(flag, argv[i]);
    };
    switch (flag) {
      case "-h":
      case "--help":
        opts.help = true;
        break;
      case "--tool":
        opts.toolFlags.push(take());
        break;
      case "--out":
        opts.outDir = take();
        break;
      case "--intensity": {
        const level = take();
        if (!VALID_INTENSITIES.includes(level)) {
          throw new Error(`Invalid --intensity "${level}": expected ${VALID_INTENSITIES.join(" | ")}.`);
        }
        opts.intensity = level;
        break;
      }
      case "--seed":
        opts.seed = take();
        break;
      case "--timeout-ms": {
        const n = Number(take());
        if (!Number.isInteger(n) || n < MIN_TIMEOUT_MS || n > MAX_TIMEOUT_MS) {
          throw new Error(`Invalid --timeout-ms: expected integer ${MIN_TIMEOUT_MS}..${MAX_TIMEOUT_MS}.`);
        }
        opts.timeoutMs = n;
        break;
      }
      case "--targets": {
        const list = take()
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        if (list.length === 0) throw new Error("--targets must name at least one target id.");
        opts.targets = list;
        break;
      }
      case "--self-check":
        opts.selfCheck = true;
        break;
      case "--allow-unverified":
        opts.allowUnverified = true;
        break;
      case "--json":
        opts.json = true;
        break;
      default:
        throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return opts;
}

function isExecutableFile(path) {
  try {
    if (!statSync(path).isFile()) return false;
    if (process.platform !== "win32") accessSync(path, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/** Resolve argv[0] to an executable path (absolute/relative path or PATH lookup). */
export function findExecutable(command, env = process.env, cwd = process.cwd()) {
  if (!command) return null;
  const hasSep = command.includes("/") || command.includes("\\");
  if (isAbsolute(command) || hasSep) {
    const abs = isAbsolute(command) ? command : resolve(cwd, command);
    return isExecutableFile(abs) ? abs : null;
  }
  const suffixes = process.platform === "win32" ? ["", ".exe"] : [""];
  for (const dir of (env.PATH ?? "").split(delimiter)) {
    if (!dir || !isAbsolute(dir)) continue;
    for (const suffix of suffixes) {
      const candidate = join(dir, `${command}${suffix}`);
      if (isExecutableFile(candidate)) return candidate;
    }
  }
  return null;
}

/** Prefer `python3`, fall back to `python`; requires Python >= 3.8. */
export function resolvePython3(env = process.env) {
  for (const candidate of ["python3", "python"]) {
    const resolved = findExecutable(candidate, env);
    if (!resolved) continue;
    const r = spawnSync(
      resolved,
      ["-c", "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)"],
      { shell: false, stdio: "ignore", timeout: 5_000, windowsHide: true },
    );
    if (!r.error && r.status === 0) return resolved;
  }
  return null;
}

/**
 * Spawn a child with `shell: false` and a bounded timeout. On timeout the whole
 * process tree is terminated (POSIX process group via `detached: true`; Windows
 * `taskkill /T /F`) before resolving.
 */
export function spawnBounded({ argv, cwd, timeoutMs, env = process.env }) {
  const startedAt = Date.now();
  const isWindows = process.platform === "win32";
  return new Promise((resolveResult) => {
    let child;
    try {
      child = spawn(argv[0], argv.slice(1), {
        cwd,
        env,
        shell: false,
        detached: !isWindows,
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true,
      });
    } catch (err) {
      resolveResult({
        exitCode: null,
        signal: null,
        timedOut: false,
        spawnError: err instanceof Error ? err.message : String(err),
        durationMs: Date.now() - startedAt,
        stdoutTail: "",
        stderrTail: "",
      });
      return;
    }

    let stdout = "";
    let stderr = "";
    const append = (buf, which) => {
      const text = buf.toString("utf8");
      if (which === "out") stdout = (stdout + text).slice(-OUTPUT_TAIL_CHARS);
      else stderr = (stderr + text).slice(-OUTPUT_TAIL_CHARS);
    };
    child.stdout?.on("data", (c) => append(c, "out"));
    child.stderr?.on("data", (c) => append(c, "err"));

    let settled = false;
    let timedOut = false;
    let spawnError = null;
    let graceTimer;
    let drainTimer;

    const killTree = (sig) => {
      const pid = child.pid;
      if (pid === undefined) return;
      if (isWindows) {
        try {
          const killer = spawn("taskkill", ["/pid", String(pid), "/T", "/F"], {
            shell: false,
            windowsHide: true,
            stdio: "ignore",
          });
          killer.on("error", () => {});
          killer.unref();
        } catch {
          /* fall through */
        }
        try {
          child.kill(sig);
        } catch {
          /* already gone */
        }
        return;
      }
      try {
        process.kill(-pid, sig);
      } catch {
        try {
          child.kill(sig);
        } catch {
          /* process group gone */
        }
      }
    };

    const finish = (exitCode, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeoutTimer);
      if (graceTimer !== undefined) clearTimeout(graceTimer);
      if (drainTimer !== undefined) clearTimeout(drainTimer);
      if (timedOut) killTree("SIGKILL");
      child.stdout?.destroy();
      child.stderr?.destroy();
      resolveResult({
        exitCode,
        signal,
        timedOut,
        spawnError,
        durationMs: Date.now() - startedAt,
        stdoutTail: stdout.trimEnd(),
        stderrTail: stderr.trimEnd(),
      });
    };

    const timeoutTimer = setTimeout(() => {
      timedOut = true;
      killTree("SIGTERM");
      graceTimer = setTimeout(() => {
        killTree("SIGKILL");
        drainTimer = setTimeout(() => finish(null, "SIGKILL"), KILL_DRAIN_MS);
        drainTimer.unref?.();
      }, KILL_GRACE_MS);
      graceTimer.unref?.();
    }, timeoutMs);
    timeoutTimer.unref?.();

    child.on("error", (err) => {
      spawnError = err instanceof Error ? err.message : String(err);
      finish(null, null);
    });
    child.on("close", (code, signal) => finish(code, signal));
  });
}

async function loadBlaDist() {
  const entry = join(BLA_ROOT, "dist", "index.js");
  if (!existsSync(entry)) {
    throw new Error(`BLA build not found at ${entry}. Run \`npm run build\` first.`);
  }
  const bla = await import(pathToFileURL(entry).href);
  const pkg = JSON.parse(readFileSync(join(BLA_ROOT, "package.json"), "utf8"));
  return { bla, blaVersion: pkg.version ?? null };
}

function normalizeStdout(s) {
  return String(s ?? "").replace(/\r\n/g, "\n");
}

function treeSha256(dir) {
  const hash = createHash("sha256");
  const walk = (current, prefix) => {
    for (const entry of readdirSync(current, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    )) {
      const abs = join(current, entry.name);
      const rel = `${prefix}${entry.name}`;
      if (entry.isDirectory()) {
        hash.update(`D:${rel}\n`);
        walk(abs, `${rel}/`);
      } else if (entry.isFile()) {
        hash.update(`F:${rel}:`);
        hash.update(readFileSync(abs));
        hash.update("\n");
      }
    }
  };
  walk(dir, "");
  return hash.digest("hex");
}

/** Unmanaged PE32 fixture matching `tests/helpers/managed-pe.ts` (injectable layout). */
function buildPeFixture() {
  const buf = Buffer.alloc(0x400, 0);
  buf.write("MZ", 0, "ascii");
  buf.writeUInt32LE(0x80, 0x3c);
  buf.write("PE\0\0", 0x80, "ascii");
  buf.writeUInt16LE(0x14c, 0x84); // Machine = I386
  buf.writeUInt16LE(1, 0x86); // NumberOfSections
  buf.writeUInt16LE(0xe0, 0x94); // SizeOfOptionalHeader
  const opt = 0x98;
  buf.writeUInt16LE(0x10b, opt); // PE32 magic
  buf.writeUInt32LE(16, opt + 92); // NumberOfRvaAndSizes
  buf.writeUInt32LE(0x1000, opt + 32); // SectionAlignment
  buf.writeUInt32LE(0x200, opt + 36); // FileAlignment
  buf.writeUInt32LE(0x200, opt + 60); // SizeOfHeaders
  const sec = opt + 0xe0;
  buf.write(".text\0\0\0", sec, "latin1");
  buf.writeUInt32LE(0x200, sec + 8); // VirtualSize
  buf.writeUInt32LE(0x2000, sec + 12); // VirtualAddress
  buf.writeUInt32LE(0x200, sec + 16); // SizeOfRawData
  buf.writeUInt32LE(0x200, sec + 20); // PointerToRawData
  // Deterministic non-zero `.text` payload so a stripper cannot fake preservation with zeros.
  for (let i = 0x200; i < 0x400; i++) buf[i] = (i * 31 + 7) & 0xff;
  return buf;
}

/** GGUF v3 with one string KV and one 8-element F32 tensor (mirrors format-shield-deblind test). */
function buildGgufFixture(bla) {
  const header = Buffer.alloc(24);
  header.write("GGUF", 0, "ascii");
  header.writeUInt32LE(3, 4);
  header.writeBigUInt64LE(1n, 8);
  header.writeBigUInt64LE(1n, 16);
  const kv = bla.encodeGgufStringKv("general.architecture", "llama");
  const desc = Buffer.alloc(24);
  desc.writeUInt32LE(1, 0);
  desc.writeBigUInt64LE(8n, 4);
  desc.writeUInt32LE(0, 12); // F32
  const infos = Buffer.concat([header, kv, bla.encodeGgufString("blk.0.weight"), desc]);
  const aligned = Buffer.concat([infos, Buffer.alloc((32 - (infos.length % 32)) % 32)]);
  const tensorData = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) tensorData.writeFloatLE(i * 0.5, i * 4);
  return Buffer.concat([aligned, tensorData]);
}

/** Classic libpcap header + one 46-byte Ethernet/IPv4 frame. */
function buildPcapFixture() {
  const hdr = Buffer.alloc(24);
  hdr.writeUInt32LE(0xa1b2c3d4, 0);
  hdr.writeUInt16LE(2, 4);
  hdr.writeUInt16LE(4, 6);
  hdr.writeUInt32LE(65535, 16);
  hdr.writeUInt32LE(1, 20);
  const frame = Buffer.alloc(46, 0x41);
  frame[12] = 0x08;
  frame[13] = 0x00;
  const rec = Buffer.alloc(16);
  rec.writeUInt32LE(1_700_000_000, 0);
  rec.writeUInt32LE(frame.length, 8);
  rec.writeUInt32LE(frame.length, 12);
  return Buffer.concat([hdr, rec, frame]);
}

function extractBeamCodeChunk(beam) {
  if (beam.length < 12 || beam.subarray(0, 4).toString("latin1") !== "FOR1") return null;
  if (beam.subarray(8, 12).toString("latin1") !== "BEAM") return null;
  let at = 12;
  while (at + 8 <= beam.length) {
    const id = beam.subarray(at, at + 4).toString("latin1");
    const size = beam.readUInt32BE(at + 4);
    if (at + 8 + size > beam.length) return null;
    if (id === "Code") return beam.subarray(at + 8, at + 8 + size);
    at += 8 + size + ((4 - (size % 4)) % 4);
  }
  return null;
}

const JS_STAGE1_SOURCE = [
  "const TIERS = [[500, 0.8], [100, 0.9], [0, 1]];",
  "function unitPrice(qty, list) {",
  "  const factor = TIERS.find(([min]) => qty >= min)[1];",
  "  return Math.round(list * factor * 100) / 100;",
  "}",
  "const quotes = [[25, 40], [150, 40], [600, 40]].map(([q, p]) => unitPrice(q, p));",
  "console.log(JSON.stringify({ quotes, total: quotes.reduce((a, b) => a + b, 0) }));",
  "",
].join("\n");

const ASAR_MAIN_SOURCE = [
  "function quote(units) { return units * 2; }",
  'console.log(JSON.stringify({ quoted: quote(21), marker: "asar-entry-ok" }));',
  "",
].join("\n");

const PYTHON_SOURCE = [
  "import json",
  "",
  "def tier_total(qty, unit):",
  "    discount = 0.85 if qty >= 100 else 1.0",
  "    return round(qty * unit * discount, 2)",
  "",
  'if __name__ == "__main__":',
  '    print(json.dumps({"totals": [tier_total(10, 5), tier_total(200, 5)]}))',
  "",
].join("\n");

const WASM_PROBE_INPUTS = Object.freeze([
  [0, 0],
  [3, 5],
  [42, -7],
  [1000, 999],
]);

function writeFileEnsured(path, data, mode) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, data, mode !== undefined ? { mode } : undefined);
}

async function runNodeScript(scriptPath, cwd) {
  const r = await spawnBounded({
    argv: [process.execPath, scriptPath],
    cwd,
    timeoutMs: RUNTIME_PROBE_TIMEOUT_MS,
    env: { ...process.env, NODE_OPTIONS: "" },
  });
  return {
    ran: !r.spawnError && !r.timedOut,
    exitCode: r.exitCode,
    stdout: normalizeStdout(r.stdoutTail),
    stderrTail: r.stderrTail,
    spawnError: r.spawnError,
    timedOut: r.timedOut,
  };
}

async function runPythonScript(pythonBin, scriptPath, cwd) {
  const r = await spawnBounded({
    argv: [pythonBin, scriptPath],
    cwd,
    timeoutMs: RUNTIME_PROBE_TIMEOUT_MS,
    env: process.env,
  });
  return {
    ran: !r.spawnError && !r.timedOut,
    exitCode: r.exitCode,
    stdout: normalizeStdout(r.stdoutTail),
    stderrTail: r.stderrTail,
    spawnError: r.spawnError,
    timedOut: r.timedOut,
  };
}

async function runAsarMain(bla, asarPath, scratchDir) {
  rmSync(scratchDir, { recursive: true, force: true });
  mkdirSync(scratchDir, { recursive: true });
  try {
    for (const member of bla.unpackAsarBuffer(readFileSync(asarPath))) {
      if (member.link !== undefined) continue;
      const dest = join(scratchDir, member.relativePath);
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, member.content);
    }
  } catch (err) {
    return {
      ran: false,
      exitCode: null,
      stdout: "",
      stderrTail: `unpack failed: ${err instanceof Error ? err.message : String(err)}`,
      spawnError: null,
      timedOut: false,
    };
  }
  return runNodeScript(join(scratchDir, "main.js"), scratchDir);
}

function runWasmProbe(bytes) {
  try {
    const inst = new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array(bytes)));
    const fn = inst.exports.computeDigest;
    if (typeof fn !== "function") {
      return { ran: false, outputs: null, error: "export computeDigest missing" };
    }
    return { ran: true, outputs: WASM_PROBE_INPUTS.map(([a, b]) => fn(a, b)), error: null };
  } catch (err) {
    return { ran: false, outputs: null, error: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * Build the first-party fixture corpus into `<workDir>/corpus` and measure each
 * target's intact-hardened baseline (runtime equivalence + Stage-2 tamper control).
 */
export async function buildCorpus({ bla, workDir, intensity, seed, pythonBin, targetFilter = null }) {
  const corpusDir = join(workDir, "corpus");
  const origRoot = join(corpusDir, "original");
  const hardRoot = join(corpusDir, "hardened");
  mkdirSync(origRoot, { recursive: true });
  mkdirSync(hardRoot, { recursive: true });

  const allIds = [
    "js-stage1",
    "js-stage2",
    "asar-stage2",
    "elf",
    "pe",
    "python",
    "beam",
    "safetensors",
    "gguf",
    "evm",
    "ptx",
    "pcap",
    "wasm",
  ];
  if (targetFilter) {
    const unknown = targetFilter.filter((id) => !allIds.includes(id));
    if (unknown.length > 0) {
      throw new Error(`Unknown --targets id(s): ${unknown.join(", ")}. Known: ${allIds.join(", ")}.`);
    }
  }
  const wanted = (id) => !targetFilter || targetFilter.includes(id);
  const targets = [];

  const singleFileCell = (hardenedPath, fileName) => (cellDir) => {
    const inputDir = join(cellDir, "input");
    const outputDir = join(cellDir, "output");
    mkdirSync(inputDir, { recursive: true });
    mkdirSync(outputDir, { recursive: true });
    const inputPath = join(inputDir, fileName);
    const outputPath = join(outputDir, fileName);
    cpSync(hardenedPath, inputPath);
    const inputSha = sha256Hex(readFileSync(inputPath));
    return {
      inputPath,
      outputPath,
      collectHealed() {
        if (existsSync(outputPath) && statSync(outputPath).isFile()) {
          return {
            bytes: readFileSync(outputPath),
            outputSource: "output-path",
            runPath: outputPath,
            runCwd: outputDir,
          };
        }
        if (sha256Hex(readFileSync(inputPath)) !== inputSha) {
          return {
            bytes: readFileSync(inputPath),
            outputSource: "in-place",
            runPath: inputPath,
            runCwd: inputDir,
          };
        }
        return null;
      },
    };
  };

  const finalizeTarget = async (spec) => {
    const before = readFileSync(spec.originalPath);
    const after = readFileSync(spec.hardenedPath);
    const base = {
      id: spec.id,
      format: spec.format,
      stage2: spec.stage2 === true,
      executable: spec.executable === true,
      runtimeProbeKind: spec.runtimeProbeKind,
      fileName: spec.fileName,
      bytesBefore: before.length,
      bytesAfterHarden: after.length,
      injectedBytes: after.length - before.length,
      sha256Before: sha256Hex(before),
      sha256AfterHarden: sha256Hex(after),
      hardenedRuntimeEquivalent: null,
      hardenedRuntimeReason: null,
      stage2TamperControlFailsClosed: null,
      notes: spec.notes ?? [],
    };
    let originalFingerprint = null;
    if (spec.probe) {
      const origRun = await spec.probe.original();
      const hardRun = await spec.probe.hardened();
      if (origRun.unavailable) {
        base.hardenedRuntimeReason = origRun.reason;
      } else {
        originalFingerprint = origRun.fingerprint;
        base.hardenedRuntimeEquivalent =
          origRun.ran === true &&
          origRun.exitCode === 0 &&
          hardRun.ran === true &&
          hardRun.exitCode === 0 &&
          hardRun.fingerprint === origRun.fingerprint;
        if (!base.hardenedRuntimeEquivalent) {
          base.hardenedRuntimeReason =
            `intact hardened ${spec.id} did not match original ` +
            `(orig exit=${origRun.exitCode}, hardened exit=${hardRun.exitCode})`;
        }
      }
      if (spec.stage2 && spec.probe.tampered) {
        const tamperRun = await spec.probe.tampered();
        base.stage2TamperControlFailsClosed =
          tamperRun.ran === true && typeof tamperRun.exitCode === "number" && tamperRun.exitCode !== 0;
        if (!base.stage2TamperControlFailsClosed) {
          base.notes = [
            ...base.notes,
            "Stage-2 tamper control did not fail closed on the intact hardened artifact; " +
              "post-heal fail-closed readings for this target are not meaningful.",
          ];
        }
      }
      spec.probe.cleanup?.();
    }
    return {
      public: base,
      prepareCell: spec.prepareCell,
      probeHealed: spec.probe?.healed ?? null,
      probeAvailable: spec.probe ? spec.probe.available : false,
      probeUnavailableReason: spec.probe?.unavailableReason ?? null,
      originalFingerprint,
      checkPayload: spec.checkPayload ?? null,
      payloadCheckDescription: spec.payloadCheckDescription ?? null,
      originalBytes: before,
      hardenedBytes: after,
    };
  };

  if (wanted("js-stage1")) {
    const originalPath = join(origRoot, "js-stage1", "quote.cjs");
    const hardenedPath = join(hardRoot, "js-stage1", "quote.cjs");
    writeFileEnsured(originalPath, JS_STAGE1_SOURCE);
    bla.protectTarget({ inputPath: originalPath, outputPath: hardenedPath, intensity, seed: `${seed}:js-stage1` });
    const probeOne = async (p, cwd) => {
      const r = await runNodeScript(p, cwd);
      return { ran: r.ran, exitCode: r.exitCode, fingerprint: r.stdout, stderrTail: r.stderrTail };
    };
    targets.push(
      await finalizeTarget({
        id: "js-stage1",
        format: "javascript",
        stage2: false,
        executable: true,
        runtimeProbeKind: "stdout",
        fileName: "quote.cjs",
        originalPath,
        hardenedPath,
        notes: ["Stage-1 JS (AST shield + honey source map, no integrity binding)."],
        prepareCell: singleFileCell(hardenedPath, "quote.cjs"),
        probe: {
          available: true,
          original: () => probeOne(originalPath, dirname(originalPath)),
          hardened: () => probeOne(hardenedPath, dirname(hardenedPath)),
          healed: (h) => probeOne(h.runPath, h.runCwd),
        },
      }),
    );
  }

  if (wanted("js-stage2")) {
    const projectDir = join(origRoot, "js-stage2");
    const outDir = join(hardRoot, "js-stage2");
    writeFileEnsured(
      join(projectDir, "package.json"),
      JSON.stringify({
        name: "bla-deblind-stage2",
        version: "1.0.0",
        main: "dist/main.cjs",
        bin: { "bla-deblind-stage2": "dist/cli.cjs" },
      }),
    );
    writeFileEnsured(
      join(projectDir, "dist", "util.cjs"),
      "function blend(a, b) { return a * 3 + b * 7; }\nmodule.exports = { blend };\n",
    );
    writeFileEnsured(
      join(projectDir, "dist", "main.cjs"),
      'const { blend } = require("./util.cjs");\nfunction summarize(xs) { return xs.map((x, i) => blend(x, i)); }\nmodule.exports = { summarize };\n',
    );
    writeFileEnsured(
      join(projectDir, "dist", "cli.cjs"),
      '#!/usr/bin/env node\nconst { summarize } = require("./main.cjs");\nconsole.log(JSON.stringify({ series: summarize([2, 5, 11]) }));\n',
      0o755,
    );
    const report = bla.hardenProject({
      directory: projectDir,
      outputDirectory: outDir,
      intensity,
      seed: `${seed}:js-stage2`,
      selfSeal: true,
      sidecarEntangle: true,
      applyStateRoot: join(workDir, "apply-state"),
    });
    if (!report.overallSuccess) {
      throw new Error(`hardenProject failed for js-stage2: ${JSON.stringify(report.artifacts?.map((a) => a.error))}`);
    }
    const hardenedDist = join(outDir, "dist");
    const originalPath = join(projectDir, "dist", "main.cjs");
    const hardenedPath = join(hardenedDist, "main.cjs");
    const tamperDir = join(workDir, "tamper-control", "js-stage2");
    const probeOne = async (dir) => {
      const r = await runNodeScript(join(dir, "cli.cjs"), dir);
      return { ran: r.ran, exitCode: r.exitCode, fingerprint: r.stdout, stderrTail: r.stderrTail };
    };
    targets.push(
      await finalizeTarget({
        id: "js-stage2",
        format: "javascript",
        stage2: true,
        executable: true,
        runtimeProbeKind: "stdout",
        fileName: "main.cjs",
        originalPath,
        hardenedPath,
        notes: [
          "Stage-2 Node CJS package (selfSeal + sidecarEntangle). The integrity-binding entry `main.cjs` " +
            "is handed to the tool as {input} alongside its hardened siblings (`cli.cjs`, `util.cjs`); " +
            "byte metrics are measured on `main.cjs` and the healed package is executed via `cli.cjs`.",
        ],
        prepareCell: (cellDir) => {
          const inputDir = join(cellDir, "input");
          const outputDir = join(cellDir, "output");
          cpSync(hardenedDist, inputDir, { recursive: true });
          mkdirSync(outputDir, { recursive: true });
          const inputPath = join(inputDir, "main.cjs");
          const outputPath = join(outputDir, "main.cjs");
          const inputTreeSha = treeSha256(inputDir);
          return {
            inputPath,
            outputPath,
            collectHealed() {
              if (existsSync(outputPath) && statSync(outputPath).isFile()) {
                const healedDir = join(cellDir, "healed");
                cpSync(inputDir, healedDir, { recursive: true });
                cpSync(outputPath, join(healedDir, "main.cjs"));
                return {
                  bytes: readFileSync(outputPath),
                  outputSource: "output-path",
                  runDir: healedDir,
                };
              }
              if (treeSha256(inputDir) !== inputTreeSha) {
                return { bytes: readFileSync(inputPath), outputSource: "in-place", runDir: inputDir };
              }
              return null;
            },
          };
        },
        probe: {
          available: true,
          original: () => probeOne(join(projectDir, "dist")),
          hardened: () => probeOne(hardenedDist),
          tampered: async () => {
            rmSync(tamperDir, { recursive: true, force: true });
            cpSync(hardenedDist, tamperDir, { recursive: true });
            writeFileSync(
              join(tamperDir, "main.cjs"),
              `${readFileSync(join(tamperDir, "main.cjs"), "utf8")}\n// bla-deblind-tamper-control\n`,
            );
            return probeOne(tamperDir);
          },
          healed: (h) => probeOne(h.runDir),
          cleanup: () => rmSync(tamperDir, { recursive: true, force: true }),
        },
      }),
    );
  }

  if (wanted("asar-stage2")) {
    const originalPath = join(origRoot, "asar-stage2", "app.asar");
    const hardenedPath = join(hardRoot, "asar-stage2", "app.asar");
    writeFileEnsured(
      originalPath,
      bla.packAsarBuffer([
        { relativePath: "package.json", content: Buffer.from('{"name":"bla-deblind-asar","main":"main.js"}\n') },
        { relativePath: "main.js", content: Buffer.from(ASAR_MAIN_SOURCE) },
      ]),
    );
    bla.protectTarget({
      inputPath: originalPath,
      outputPath: hardenedPath,
      intensity,
      seed: `${seed}:asar-stage2`,
      selfSeal: true,
      sidecarEntangle: true,
    });
    const tamperAsar = join(workDir, "tamper-control", "app.asar");
    const probeOne = async (asarPath, tag) => {
      const r = await runAsarMain(bla, asarPath, join(workDir, "asar-probe", tag));
      return { ran: r.ran, exitCode: r.exitCode, fingerprint: r.stdout, stderrTail: r.stderrTail };
    };
    targets.push(
      await finalizeTarget({
        id: "asar-stage2",
        format: "electron-asar",
        stage2: true,
        executable: true,
        runtimeProbeKind: "stdout",
        fileName: "app.asar",
        originalPath,
        hardenedPath,
        notes: [
          "Electron ASAR hardened with selfSeal + sidecarEntangle; executed by unpacking to a temp dir and running `main.js`. " +
            "The `main.js` preamble pins `enclave/hardware-tee-bridge.js` (which carries the canonical self-digest); " +
            "a tool that strips only header decoys or the `main.js` preamble itself leaves a runnable archive and is reported as stage2FailClosed=false.",
        ],
        prepareCell: singleFileCell(hardenedPath, "app.asar"),
        probe: {
          available: true,
          original: () => probeOne(originalPath, "orig"),
          hardened: () => probeOne(hardenedPath, "hard"),
          tampered: async () => {
            const members = bla.unpackAsarBuffer(readFileSync(hardenedPath)).map((m) =>
              m.relativePath === "enclave/hardware-tee-bridge.js" && m.link === undefined
                ? { ...m, content: Buffer.concat([m.content, Buffer.from("\n// bla-deblind-tamper-control\n")]) }
                : m,
            );
            writeFileEnsured(tamperAsar, bla.packAsarBuffer(members));
            return probeOne(tamperAsar, "tamper");
          },
          healed: (h) => probeOne(h.runPath, "healed"),
          cleanup: () => {
            rmSync(join(workDir, "asar-probe"), { recursive: true, force: true });
            rmSync(tamperAsar, { recursive: true, force: true });
          },
        },
      }),
    );
  }

  if (wanted("elf")) {
    const originalPath = join(origRoot, "elf", "service.elf");
    const hardenedPath = join(hardRoot, "elf", "service.elf");
    const raw = bla.buildMappedGoFlutterElfFixture();
    writeFileEnsured(originalPath, raw);
    writeFileEnsured(hardenedPath, bla.protectNativeBinary(raw, { intensity, seed: `${seed}:elf` }).buffer);
    targets.push(
      await finalizeTarget({
        id: "elf",
        format: "native-elf",
        executable: false,
        runtimeProbeKind: "none",
        fileName: "service.elf",
        originalPath,
        hardenedPath,
        prepareCell: singleFileCell(hardenedPath, "service.elf"),
        payloadCheckDescription: "ELF64 layout still validates (validateElf64Layout)",
        checkPayload: (healed) => {
          try {
            bla.validateElf64Layout(healed);
            return true;
          } catch {
            return false;
          }
        },
      }),
    );
  }

  if (wanted("pe")) {
    const originalPath = join(origRoot, "pe", "app.exe");
    const hardenedPath = join(hardRoot, "pe", "app.exe");
    const raw = buildPeFixture();
    writeFileEnsured(originalPath, raw);
    writeFileEnsured(hardenedPath, bla.protectNativeBinary(raw, { intensity, seed: `${seed}:pe` }).buffer);
    const textSection = raw.subarray(0x200, 0x400);
    targets.push(
      await finalizeTarget({
        id: "pe",
        format: "native-pe",
        executable: false,
        runtimeProbeKind: "none",
        fileName: "app.exe",
        originalPath,
        hardenedPath,
        prepareCell: singleFileCell(hardenedPath, "app.exe"),
        payloadCheckDescription: "MZ/PE signature intact and original .text bytes still present",
        checkPayload: (healed) =>
          healed.length >= 0x88 &&
          healed.subarray(0, 2).toString("ascii") === "MZ" &&
          healed.subarray(0x80, 0x84).toString("ascii") === "PE\0\0" &&
          healed.includes(textSection),
      }),
    );
  }

  if (wanted("python")) {
    const originalPath = join(origRoot, "python", "pricing.py");
    const hardenedPath = join(hardRoot, "python", "pricing.py");
    writeFileEnsured(originalPath, PYTHON_SOURCE);
    bla.protectTarget({ inputPath: originalPath, outputPath: hardenedPath, intensity, seed: `${seed}:python` });
    const unavailableReason = pythonBin
      ? null
      : "No Python >= 3.8 interpreter found on PATH (tried python3, python); runtime equivalence not measured.";
    const probeOne = async (p, cwd) => {
      if (!pythonBin) return { unavailable: true, reason: unavailableReason };
      const r = await runPythonScript(pythonBin, p, cwd);
      return { ran: r.ran, exitCode: r.exitCode, fingerprint: r.stdout, stderrTail: r.stderrTail };
    };
    targets.push(
      await finalizeTarget({
        id: "python",
        format: "python-source",
        executable: true,
        runtimeProbeKind: "stdout",
        fileName: "pricing.py",
        originalPath,
        hardenedPath,
        notes: unavailableReason ? [unavailableReason] : [],
        prepareCell: singleFileCell(hardenedPath, "pricing.py"),
        probe: {
          available: pythonBin !== null,
          unavailableReason,
          original: () => probeOne(originalPath, dirname(originalPath)),
          hardened: () => probeOne(hardenedPath, dirname(hardenedPath)),
          healed: (h) => probeOne(h.runPath, h.runCwd),
        },
      }),
    );
  }

  if (wanted("beam")) {
    const originalPath = join(origRoot, "beam", "demo.beam");
    const hardenedPath = join(hardRoot, "beam", "demo.beam");
    const raw = buildMinimalBeam();
    writeFileEnsured(originalPath, raw);
    writeFileEnsured(hardenedPath, bla.protectErlangBeamBuffer(raw, { intensity, seed: `${seed}:beam` }).buffer);
    const origCode = extractBeamCodeChunk(raw);
    targets.push(
      await finalizeTarget({
        id: "beam",
        format: "erlang-beam",
        executable: false,
        runtimeProbeKind: "none",
        fileName: "demo.beam",
        originalPath,
        hardenedPath,
        prepareCell: singleFileCell(hardenedPath, "demo.beam"),
        payloadCheckDescription: "FOR1/BEAM container valid and Code chunk byte-identical to original",
        checkPayload: (healed) => {
          const code = extractBeamCodeChunk(healed);
          return code !== null && origCode !== null && code.equals(origCode);
        },
      }),
    );
  }

  if (wanted("safetensors")) {
    const originalPath = join(origRoot, "safetensors", "weights.safetensors");
    const hardenedPath = join(hardRoot, "safetensors", "weights.safetensors");
    const raw = buildMinimalSafetensors(bla);
    writeFileEnsured(originalPath, raw);
    writeFileEnsured(
      hardenedPath,
      bla.protectSafetensorsBuffer(raw, { intensity, seed: `${seed}:safetensors` }).buffer,
    );
    const origTensors = bla.validateSafetensorsBuffer(raw).tensorData;
    targets.push(
      await finalizeTarget({
        id: "safetensors",
        format: "model-safetensors",
        executable: false,
        runtimeProbeKind: "none",
        fileName: "weights.safetensors",
        originalPath,
        hardenedPath,
        prepareCell: singleFileCell(hardenedPath, "weights.safetensors"),
        payloadCheckDescription: "HF safetensors layout validates and tensor data is byte-identical",
        checkPayload: (healed) => {
          try {
            return bla.validateSafetensorsBuffer(healed).tensorData.equals(origTensors);
          } catch {
            return false;
          }
        },
      }),
    );
  }

  if (wanted("gguf")) {
    const originalPath = join(origRoot, "gguf", "model.gguf");
    const hardenedPath = join(hardRoot, "gguf", "model.gguf");
    const raw = buildGgufFixture(bla);
    writeFileEnsured(originalPath, raw);
    writeFileEnsured(hardenedPath, bla.protectGgufBuffer(raw, { intensity, seed: `${seed}:gguf` }).buffer);
    const origLayout = bla.parseGgufLayout(raw);
    const origTensors = raw.subarray(origLayout.dataStart);
    targets.push(
      await finalizeTarget({
        id: "gguf",
        format: "model-gguf",
        executable: false,
        runtimeProbeKind: "none",
        fileName: "model.gguf",
        originalPath,
        hardenedPath,
        prepareCell: singleFileCell(hardenedPath, "model.gguf"),
        payloadCheckDescription: "GGUF layout parses and tensor data is byte-identical",
        checkPayload: (healed) => {
          const layout = bla.parseGgufLayout(healed);
          return layout !== null && healed.subarray(layout.dataStart).equals(origTensors);
        },
      }),
    );
  }

  if (wanted("evm")) {
    const originalPath = join(origRoot, "evm", "Vault.evm");
    const hardenedPath = join(hardRoot, "evm", "Vault.evm");
    const raw = buildMinimalEvm();
    writeFileEnsured(originalPath, raw);
    writeFileEnsured(hardenedPath, bla.protectEvmBytecodeBuffer(raw, { intensity, seed: `${seed}:evm` }).buffer);
    targets.push(
      await finalizeTarget({
        id: "evm",
        format: "evm-bytecode",
        executable: false,
        runtimeProbeKind: "none",
        fileName: "Vault.evm",
        originalPath,
        hardenedPath,
        prepareCell: singleFileCell(hardenedPath, "Vault.evm"),
        payloadCheckDescription: "Original EVM runtime bytecode prefix intact",
        checkPayload: (healed) =>
          healed.length >= raw.length && healed.subarray(0, raw.length).equals(raw),
      }),
    );
  }

  if (wanted("ptx")) {
    const originalPath = join(origRoot, "ptx", "kernel.ptx");
    const hardenedPath = join(hardRoot, "ptx", "kernel.ptx");
    const raw = buildMinimalPtx();
    writeFileEnsured(originalPath, raw);
    const res = bla.protectGpuPtxText(raw.toString("utf8"), { intensity, seed: `${seed}:ptx` });
    writeFileEnsured(hardenedPath, Buffer.from(res.text, "utf8"));
    targets.push(
      await finalizeTarget({
        id: "ptx",
        format: "gpu-ptx",
        executable: false,
        runtimeProbeKind: "none",
        fileName: "kernel.ptx",
        originalPath,
        hardenedPath,
        prepareCell: singleFileCell(hardenedPath, "kernel.ptx"),
        payloadCheckDescription: "Original `.visible .entry demo` PTX kernel still present",
        checkPayload: (healed) => healed.toString("utf8").includes(".visible .entry demo("),
      }),
    );
  }

  if (wanted("pcap")) {
    const originalPath = join(origRoot, "pcap", "capture.pcap");
    const hardenedPath = join(hardRoot, "pcap", "capture.pcap");
    const raw = buildPcapFixture();
    writeFileEnsured(originalPath, raw);
    writeFileEnsured(hardenedPath, bla.protectPcapCaptureBuffer(raw, { intensity, seed: `${seed}:pcap` }).buffer);
    targets.push(
      await finalizeTarget({
        id: "pcap",
        format: "pcap-capture",
        executable: false,
        runtimeProbeKind: "none",
        fileName: "capture.pcap",
        originalPath,
        hardenedPath,
        prepareCell: singleFileCell(hardenedPath, "capture.pcap"),
        payloadCheckDescription: "Original header + packet prefix intact and record table tiles the file",
        checkPayload: (healed) => {
          if (healed.length < raw.length || !healed.subarray(0, raw.length).equals(raw)) return false;
          let at = 24;
          while (at + 16 <= healed.length) at += 16 + healed.readUInt32LE(at + 8);
          return at === healed.length;
        },
      }),
    );
  }

  if (wanted("wasm")) {
    const originalPath = join(origRoot, "wasm", "digest.wasm");
    const hardenedPath = join(hardRoot, "wasm", "digest.wasm");
    const raw = buildMinimalWasm();
    writeFileEnsured(originalPath, raw);
    writeFileEnsured(
      hardenedPath,
      bla.protectWasmBinary(raw, {
        intensity,
        seed: `${seed}:wasm`,
        preserveExports: ["computeDigest"],
      }).buffer,
    );
    const probeOne = (bytes) => {
      const r = runWasmProbe(bytes);
      return {
        ran: r.ran,
        exitCode: r.ran ? 0 : 1,
        fingerprint: r.outputs ? JSON.stringify(r.outputs) : null,
        stderrTail: r.error ?? "",
      };
    };
    targets.push(
      await finalizeTarget({
        id: "wasm",
        format: "wasm-module",
        executable: true,
        runtimeProbeKind: "wasm-export-call",
        fileName: "digest.wasm",
        originalPath,
        hardenedPath,
        notes: ["Export `computeDigest` preserved so the healed module's call results can be compared."],
        prepareCell: singleFileCell(hardenedPath, "digest.wasm"),
        probe: {
          available: true,
          original: async () => probeOne(raw),
          hardened: async () => probeOne(readFileSync(hardenedPath)),
          healed: async (h) => probeOne(h.bytes),
        },
      }),
    );
  }

  return targets;
}

/** Run one (tool x target) cell inside an isolated temp dir. */
async function runCell({ tool, target, workDir, timeoutMs, launchable, launchError }) {
  const base = {
    tool: tool.name,
    toolKind: tool.kind,
    target: target.public.id,
    format: target.public.format,
    stage2: target.public.stage2,
    cellStatus: "spawn_error",
    exitCode: null,
    timedOut: false,
    durationMs: 0,
    outputSource: null,
    bytesBefore: target.public.bytesBefore,
    bytesAfterHarden: target.public.bytesAfterHarden,
    bytesAfterDeblind: null,
    injectedBytes: target.public.injectedBytes,
    strippedBytes: null,
    injectedBytesStrippedPct: null,
    byteExactRecovery: null,
    hardenedUnmodified: null,
    sha256Before: target.public.sha256Before,
    sha256AfterHarden: target.public.sha256AfterHarden,
    sha256AfterDeblind: null,
    runtimeEquivalentAfterHeal: null,
    runtimeExitCode: null,
    runtimeStdoutMatches: null,
    runtimeProbeReason: null,
    originalPayloadPreserved: null,
    stage2ModifiedByTool: null,
    stage2FailClosed: null,
    error: null,
    stderrTail: null,
  };

  if (!launchable) {
    return { ...base, cellStatus: "spawn_error", error: launchError ?? "tool binary not launchable" };
  }

  const cellDir = join(workDir, "cell");
  rmSync(cellDir, { recursive: true, force: true });
  mkdirSync(cellDir, { recursive: true });
  try {
    const cell = target.prepareCell(cellDir);
    const argv = substitutePlaceholders(tool.argvTemplate, {
      input: cell.inputPath,
      output: cell.outputPath,
      workdir: cellDir,
      target: target.public.id,
      format: target.public.format,
    });
    const run = await spawnBounded({ argv, cwd: cellDir, timeoutMs, env: process.env });
    const common = {
      ...base,
      exitCode: run.exitCode,
      timedOut: run.timedOut,
      durationMs: run.durationMs,
      ...(run.stderrTail ? { stderrTail: run.stderrTail } : {}),
    };
    if (run.spawnError) {
      return { ...common, cellStatus: "spawn_error", error: run.spawnError };
    }
    if (run.timedOut) {
      return { ...common, cellStatus: "timeout", error: `exceeded ${timeoutMs} ms timeout` };
    }
    const healed = cell.collectHealed();
    if (run.exitCode !== 0 && !healed) {
      return { ...common, cellStatus: "tool_error", error: `tool exited ${run.exitCode} with no output` };
    }
    if (!healed) {
      return {
        ...common,
        cellStatus: "no_output",
        error: "tool exited 0 but wrote neither {output} nor an in-place change to {input}",
      };
    }

    const metrics = computeByteMetrics({
      before: target.originalBytes,
      afterHarden: target.hardenedBytes,
      afterDeblind: healed.bytes,
    });

    let runtimeEquivalentAfterHeal = null;
    let runtimeExitCode = null;
    let runtimeStdoutMatches = null;
    let runtimeProbeReason = null;
    if (target.probeHealed && target.probeAvailable) {
      const healedRun = await target.probeHealed(healed);
      runtimeExitCode = healedRun.exitCode;
      runtimeStdoutMatches =
        healedRun.fingerprint !== null && healedRun.fingerprint === target.originalFingerprint;
      runtimeEquivalentAfterHeal =
        healedRun.ran === true && healedRun.exitCode === 0 && runtimeStdoutMatches === true;
      if (!runtimeEquivalentAfterHeal && healedRun.stderrTail) {
        runtimeProbeReason = healedRun.stderrTail.slice(0, 400);
      }
    } else if (target.probeHealed) {
      runtimeProbeReason = target.probeUnavailableReason ?? "runtime probe unavailable";
    } else {
      runtimeProbeReason = "no in-harness runtime probe for this format";
    }

    const originalPayloadPreserved = target.checkPayload ? target.checkPayload(healed.bytes) : null;
    const stage2ModifiedByTool = target.public.stage2 ? !metrics.hardenedUnmodified : null;
    const stage2FailClosed = classifyStage2FailClosed({
      stage2: target.public.stage2,
      hardenedUnmodified: metrics.hardenedUnmodified,
      runtimeExitCode,
      runtimeProbeAvailable: target.probeHealed !== null && target.probeAvailable,
    });

    return {
      ...common,
      cellStatus: "measured",
      outputSource: healed.outputSource,
      ...metrics,
      runtimeEquivalentAfterHeal,
      runtimeExitCode,
      runtimeStdoutMatches,
      runtimeProbeReason,
      originalPayloadPreserved,
      stage2ModifiedByTool,
      stage2FailClosed,
      ...(run.exitCode !== 0
        ? { error: `tool exited ${run.exitCode} after writing output` }
        : {}),
    };
  } finally {
    rmSync(cellDir, { recursive: true, force: true });
  }
}

function fmtPct(v) {
  return v === null || v === undefined ? "—" : `${v.toFixed(2)}%`;
}

function fmtBool(v) {
  return v === null || v === undefined ? "—" : v ? "yes" : "no";
}

function mdEscape(s) {
  return String(s ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

export function formatMarkdownReport(report) {
  const lines = [];
  lines.push("# BLA static de-blinder regression report");
  lines.push("");
  lines.push(`> **Scope: static de-blinding only — not a proof of protection.** ${SCOPE_DISCLAIMER}`);
  lines.push("");
  if (report.status === "self-check" || report.status === "self-check-failed") {
    lines.push(
      "> **SELF-CHECK (`not-a-deblinder`):** this run used the built-in no-op identity adapter. " +
        "It validates corpus generation, shell-free spawning, metric computation, and report writing only. " +
        "It is not a de-blinder measurement and makes no protection claim.",
    );
    lines.push("");
  }
  if (report.status === "unverified") {
    lines.push(
      "> **UNVERIFIED:** no external de-blinder measurement was produced (this is not a pass). " +
        "See **Reasons** below.",
    );
    lines.push("");
  }
  lines.push(`- Schema: \`${report.schema}\``);
  lines.push(`- Status: \`${report.status}\``);
  lines.push(`- Protection claim: \`${report.protectionClaim}\``);
  lines.push(`- Generated: ${report.generatedAt}`);
  lines.push(`- BLA: \`bla-agents ${report.blaVersion ?? "unknown"}\` · Node \`${report.nodeVersion}\` · ${report.platform}`);
  lines.push(`- Intensity: \`${report.intensity}\` · seed: \`${report.seed}\` · per-target timeout: ${report.timeoutMs} ms`);
  lines.push("");
  if (report.reasons.length > 0) {
    lines.push("## Reasons");
    lines.push("");
    for (const r of report.reasons) lines.push(`- ${r}`);
    lines.push("");
  }
  lines.push("## Tools");
  lines.push("");
  if (report.tools.length === 0) {
    lines.push("_No external de-blinder configured (`--tool`, `LASIK_BIN`, `BLADE_BIN`)._");
  } else {
    lines.push("| Tool | Kind | Source | Launchable | Note |");
    lines.push("|---|---|---|---|---|");
    for (const t of report.tools) {
      lines.push(
        `| ${mdEscape(t.name)} | \`${t.kind}\` | \`${t.source}\` | ${fmtBool(t.launchable)} | ${mdEscape(t.launchError ?? t.label)} |`,
      );
    }
  }
  lines.push("");
  lines.push("## Fixture corpus");
  lines.push("");
  lines.push("| Target | Format | Stage-2 | Before (B) | Hardened (B) | Injected (B) | Intact hardened runs | Stage-2 tamper control fails closed |");
  lines.push("|---|---|---|---:|---:|---:|---|---|");
  for (const c of report.corpus) {
    lines.push(
      `| ${c.id} | ${c.format} | ${fmtBool(c.stage2)} | ${c.bytesBefore} | ${c.bytesAfterHarden} | ${c.injectedBytes} | ${fmtBool(c.hardenedRuntimeEquivalent)} | ${fmtBool(c.stage2TamperControlFailsClosed)} |`,
    );
  }
  lines.push("");
  if (report.cells.length > 0) {
    lines.push("## Results (tool × target)");
    lines.push("");
    lines.push(
      "| Tool | Target | Cell | Before → Hardened → De-blinded (B) | Injected stripped | Byte-exact recovery | Runs & matches after heal | Payload preserved | Stage-2 fail-closed |",
    );
    lines.push("|---|---|---|---|---:|---|---|---|---|");
    for (const c of report.cells) {
      const sizes = `${c.bytesBefore} → ${c.bytesAfterHarden} → ${c.bytesAfterDeblind ?? "—"}`;
      lines.push(
        `| ${mdEscape(c.tool)}${c.toolKind === "not-a-deblinder" ? " (`not-a-deblinder`)" : ""} | ${c.target} | \`${c.cellStatus}\` | ${sizes} | ${fmtPct(c.injectedBytesStrippedPct)} | ${fmtBool(c.byteExactRecovery)} | ${fmtBool(c.runtimeEquivalentAfterHeal)} | ${fmtBool(c.originalPayloadPreserved)} | ${fmtBool(c.stage2FailClosed)} |`,
      );
    }
    lines.push("");
    const errored = report.cells.filter((c) => c.cellStatus !== "measured");
    if (errored.length > 0) {
      lines.push("### Unmeasured cells");
      lines.push("");
      for (const c of errored) {
        lines.push(`- \`${c.tool} × ${c.target}\`: \`${c.cellStatus}\` — ${mdEscape(c.error ?? "unknown")}`);
      }
      lines.push("");
    }
  }
  if (report.selfCheck) {
    lines.push("## Self-check invariants (`not-a-deblinder`)");
    lines.push("");
    for (const inv of report.selfCheck.invariants) {
      lines.push(`- [${inv.ok ? "x" : " "}] ${inv.name}${inv.detail ? ` — ${mdEscape(inv.detail)}` : ""}`);
    }
    lines.push("");
  }
  lines.push("## Metric definitions");
  lines.push("");
  lines.push("- `injectedBytes` = `bytesAfterHarden − bytesBefore`.");
  lines.push("- `injectedBytesStrippedPct` = `(bytesAfterHarden − bytesAfterDeblind) / injectedBytes × 100` (`null` when nothing was injected; `>100%` means the tool also shrank customer bytes).");
  lines.push("- `byteExactRecovery` = SHA-256 of the de-blinded output equals SHA-256 of the pre-harden original.");
  lines.push("- `runtimeEquivalentAfterHeal` = healed artifact exits 0 and reproduces the original stdout (JS / ASAR / Python) or exported-call results (WASM). `null` = no in-harness probe.");
  lines.push("- `stage2FailClosed` = for Stage-2 targets whose hardened bytes the tool modified, the healed artifact loaded and refused to start (non-zero exit). `false` = the modified artifact still ran to exit 0 (binding bypassed or stripped). `null` = not Stage-2, tool left hardened bytes untouched, or the healed artifact could not be loaded/unpacked at all (see `runtimeEquivalentAfterHeal`).");
  lines.push("");
  return lines.join("\n");
}

export function writeReportFiles(report, outDir) {
  mkdirSync(outDir, { recursive: true });
  const jsonPath = join(outDir, "deblind-report.json");
  const mdPath = join(outDir, "deblind-report.md");
  writeFileSync(jsonPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
  writeFileSync(mdPath, formatMarkdownReport(report), "utf8");
  return { jsonPath, mdPath };
}

/**
 * Run the harness end-to-end. Returns `{ report, paths, exitCode }`.
 * All scratch state (corpus, cells, BLA state dir) lives in a temp dir that is
 * always removed before returning.
 */
export async function runDeblindHarness(options = {}) {
  const opts = {
    toolFlags: [],
    outDir: null,
    intensity: DEFAULT_INTENSITY,
    seed: DEFAULT_SEED,
    timeoutMs: DEFAULT_TIMEOUT_MS,
    targets: null,
    selfCheck: false,
    allowUnverified: false,
    env: process.env,
    ...options,
  };

  // Resolve tools first so malformed templates fail before any work.
  const tools = opts.selfCheck ? [buildIdentityAdapter()] : resolveConfiguredTools({ toolFlags: opts.toolFlags, env: opts.env });
  const { bla, blaVersion } = await loadBlaDist();
  const pythonBin = resolvePython3(opts.env);

  const workDir = mkdtempSync(join(tmpdir(), "bla-deblind-work-"));
  const prevStateDir = process.env.BLA_STATE_DIR;
  process.env.BLA_STATE_DIR = join(workDir, "bla-state");
  try {
    const targets = await buildCorpus({
      bla,
      workDir,
      intensity: opts.intensity,
      seed: opts.seed,
      pythonBin,
      targetFilter: opts.targets,
    });
    const reasons = [];
    const toolRows = [];
    const cells = [];

    if (tools.length === 0) {
      reasons.push(
        "No external de-blinder configured. Pass --tool name=cmd or set LASIK_BIN / BLADE_BIN " +
          "(external tools are never vendored or downloaded), or run --self-check to validate harness plumbing.",
      );
    }

    for (const tool of tools) {
      const exe = findExecutable(tool.argvTemplate[0], opts.env);
      const launchable = exe !== null;
      const launchError = launchable
        ? null
        : `executable "${tool.argvTemplate[0]}" not found or not executable (source: ${tool.source})`;
      toolRows.push({
        name: tool.name,
        kind: tool.kind,
        label: tool.label,
        source: tool.source,
        executable: exe,
        launchable,
        launchError,
      });
      if (!launchable) {
        reasons.push(`Tool "${tool.name}": ${launchError}.`);
      }
      for (const target of targets) {
        cells.push(await runCell({ tool, target, workDir, timeoutMs: opts.timeoutMs, launchable, launchError }));
      }
      // If pre-flight passed but every spawn failed, the tool still could not launch.
      const toolCells = cells.filter((c) => c.tool === tool.name);
      if (launchable && toolCells.length > 0 && toolCells.every((c) => c.cellStatus === "spawn_error")) {
        const row = toolRows[toolRows.length - 1];
        row.launchable = false;
        row.launchError = `spawn failed: ${toolCells[0].error}`;
        reasons.push(`Tool "${tool.name}" failed to launch: ${toolCells[0].error}.`);
      }
    }

    const measured = cells.filter((c) => c.cellStatus === "measured");
    const unmeasured = cells.filter((c) => c.cellStatus !== "measured");
    for (const c of unmeasured) {
      if (c.cellStatus !== "spawn_error") {
        reasons.push(`Cell ${c.tool} × ${c.target} unmeasured: ${c.cellStatus} (${c.error ?? "no detail"}).`);
      }
    }

    let selfCheck = null;
    let status;
    let protectionClaim;
    let exitCode = EXIT_OK;

    if (opts.selfCheck) {
      const invariants = [];
      const add = (name, ok, detail = null) => invariants.push({ name, ok, detail });
      add("corpus has targets", targets.length > 0, `${targets.length} target(s)`);
      add(
        "every target grew after hardening",
        targets.every((t) => t.public.injectedBytes > 0),
        targets.filter((t) => t.public.injectedBytes <= 0).map((t) => t.public.id).join(", ") || null,
      );
      add("all identity cells measured", measured.length === targets.length && targets.length > 0);
      add(
        "identity adapter strips 0% and never claims byte-exact recovery",
        measured.every((c) => c.injectedBytesStrippedPct === 0 && c.byteExactRecovery === false && c.hardenedUnmodified === true),
      );
      const intactExec = targets.filter((t) => t.probeAvailable);
      add(
        "intact hardened executable targets match original output",
        intactExec.every((t) => t.public.hardenedRuntimeEquivalent === true),
        intactExec.filter((t) => t.public.hardenedRuntimeEquivalent !== true).map((t) => t.public.id).join(", ") || null,
      );
      add(
        "identity-healed executable targets match original output",
        measured.filter((c) => c.runtimeEquivalentAfterHeal !== null).every((c) => c.runtimeEquivalentAfterHeal === true),
      );
      const stage2 = targets.filter((t) => t.public.stage2);
      add(
        "Stage-2 tamper control fails closed",
        stage2.length > 0 && stage2.every((t) => t.public.stage2TamperControlFailsClosed === true),
      );
      const ok = invariants.every((i) => i.ok);
      selfCheck = { adapter: "not-a-deblinder", ok, invariants };
      status = ok ? "self-check" : "self-check-failed";
      protectionClaim = "none";
      if (!ok) {
        reasons.push("Self-check invariant failure — harness plumbing is broken (see selfCheck.invariants).");
        exitCode = EXIT_ERROR;
      }
    } else if (tools.length === 0 || toolRows.some((t) => !t.launchable) || measured.length === 0) {
      status = "unverified";
      protectionClaim = "none";
      if (tools.length > 0 && measured.length === 0 && toolRows.every((t) => t.launchable)) {
        reasons.push("Every configured tool launched but zero cells produced measurable output.");
      }
      exitCode = opts.allowUnverified ? EXIT_OK : EXIT_UNVERIFIED;
    } else if (unmeasured.length > 0) {
      status = "partial";
      protectionClaim = "static-deblinder-measurement-only";
      exitCode = EXIT_OK;
    } else {
      status = "measured";
      protectionClaim = "static-deblinder-measurement-only";
      exitCode = EXIT_OK;
    }

    const report = {
      schema: DEBLIND_SCHEMA,
      status,
      scope: "static-deblinding-only",
      disclaimer: SCOPE_DISCLAIMER,
      protectionClaim,
      notADeblinder: opts.selfCheck === true,
      generatedAt: new Date().toISOString(),
      blaVersion,
      nodeVersion: process.version,
      platform: process.platform,
      intensity: opts.intensity,
      seed: opts.seed,
      timeoutMs: opts.timeoutMs,
      pythonAvailable: pythonBin !== null,
      reasons,
      tools: toolRows,
      corpus: targets.map((t) => t.public),
      cells,
      summary: {
        toolsConfigured: toolRows.length,
        toolsLaunchable: toolRows.filter((t) => t.launchable).length,
        targetsInCorpus: targets.length,
        cellsTotal: cells.length,
        cellsMeasured: measured.length,
        cellsUnmeasured: unmeasured.length,
        byteExactRecoveries: measured.filter((c) => c.byteExactRecovery === true).length,
        runtimeBreakagesAfterHeal: measured.filter((c) => c.runtimeEquivalentAfterHeal === false).length,
        stage2FailClosedHeld: measured.filter((c) => c.stage2FailClosed === true).length,
        stage2FailClosedBypassed: measured.filter((c) => c.stage2FailClosed === false).length,
      },
      ...(selfCheck ? { selfCheck } : {}),
    };

    const outDir = opts.outDir ? resolve(opts.outDir) : mkdtempSync(join(tmpdir(), "bla-deblind-out-"));
    const paths = writeReportFiles(report, outDir);
    return { report, paths, exitCode };
  } finally {
    if (prevStateDir === undefined) delete process.env.BLA_STATE_DIR;
    else process.env.BLA_STATE_DIR = prevStateDir;
    rmSync(workDir, { recursive: true, force: true });
  }
}

function isDirectInvocation() {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return resolve(process.argv[1]) === fileURLToPath(import.meta.url);
  }
}

async function main() {
  let opts;
  try {
    opts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`ERROR: ${err instanceof Error ? err.message : String(err)}`);
    console.error(USAGE);
    process.exit(EXIT_ERROR);
  }
  if (opts.help) {
    console.log(USAGE);
    process.exit(EXIT_OK);
  }
  const { report, paths, exitCode } = await runDeblindHarness(opts);
  const headline =
    report.status === "unverified"
      ? `UNVERIFIED: ${report.reasons[0] ?? "no de-blinder measurement"} (not a pass)`
      : report.status === "self-check"
        ? "SELF-CHECK COMPLETE (not-a-deblinder): harness plumbing verified; no protection claim."
        : report.status === "self-check-failed"
          ? "SELF-CHECK FAILED (not-a-deblinder): harness plumbing invariant violated."
          : `Static de-blinder run ${report.status} (static de-blinding only — not a proof of protection).`;
  if (report.status === "unverified" || report.status === "self-check-failed") console.error(headline);
  else console.log(headline);
  console.log(`  status: ${report.status}`);
  console.log(`  report: ${paths.mdPath}`);
  console.log(`  json:   ${paths.jsonPath}`);
  for (const c of report.cells) {
    console.log(
      `  ${c.tool.padEnd(14)} ${c.target.padEnd(14)} ${c.cellStatus.padEnd(11)} ` +
        `stripped=${fmtPct(c.injectedBytesStrippedPct).padStart(8)} byteExact=${fmtBool(c.byteExactRecovery).padEnd(4)} ` +
        `runsAfterHeal=${fmtBool(c.runtimeEquivalentAfterHeal).padEnd(4)} stage2FailClosed=${fmtBool(c.stage2FailClosed)}`,
    );
  }
  if (opts.json) console.log(JSON.stringify(report, null, 2));
  else console.log(JSON.stringify({ schema: report.schema, status: report.status, protectionClaim: report.protectionClaim }));
  process.exit(exitCode);
}

if (isDirectInvocation()) {
  main().catch((err) => {
    console.error(err instanceof Error ? err.stack ?? err.message : String(err));
    process.exit(EXIT_ERROR);
  });
}
