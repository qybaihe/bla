import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fstatSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmdirSync,
  unlinkSync,
  writeFileSync,
  type Stats,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { BLA_IDENTITY } from "../identity.js";
import {
  getClientConfigAdapter,
  normalizeClientId,
  resolveSupportedAgentClients,
  type AgentClientDefinition,
  type ClientConfigFormat,
  type McpServerRegistration,
  type SupportedAgentClientId,
} from "./clients.js";

export type ClientSelectionSource = "explicit" | "auto-discovered" | "default-all";
export type SetupSelectionMode = "explicit" | "discovered" | "all-default";

export interface PlannedSetupAction {
  readonly clientId: SupportedAgentClientId;
  readonly displayName: string;
  readonly format: ClientConfigFormat;
  readonly configPath: string;
  readonly backupPath: string | null;
  readonly skillPath: string;
  readonly mcpCommand: string;
  readonly mcpArgs: readonly string[];
  readonly clientDetected: boolean;
  readonly selectionSource: ClientSelectionSource;
  readonly status: "planned" | "applied" | "error" | "conflict";
  readonly applied: boolean;
  readonly mcpEnabled?: boolean;
  readonly error?: string;
}

export type ClientSetupResult = PlannedSetupAction;

export interface SetupRunOptions {
  readonly clientIds?: readonly (SupportedAgentClientId | string)[];
  readonly clients?: readonly (SupportedAgentClientId | string)[];
  readonly allDetected?: boolean;
  readonly onlyDetected?: boolean;
  readonly includeUndetected?: boolean;
  readonly dryRun?: boolean;
  readonly yes?: boolean;
  readonly force?: boolean;
  readonly homeDir?: string;
  readonly platform?: NodeJS.Platform;
  readonly env?: NodeJS.ProcessEnv;
  readonly mcpCommand?: string;
  readonly mcpArgs?: readonly string[];
}

export type SetupOptions = SetupRunOptions;

export interface SetupRunResult {
  readonly status: "planned" | "applied" | "error" | "conflict" | "partial";
  readonly actions: readonly PlannedSetupAction[];
  readonly results: readonly PlannedSetupAction[];
  readonly discoveredClients: readonly SupportedAgentClientId[];
  readonly explicitClients: readonly SupportedAgentClientId[];
  readonly selectionMode: SetupSelectionMode;
  readonly manifestPath: string | null;
  readonly message: string;
}

export type SetupReport = SetupRunResult;

export interface InstalledClientRecord {
  readonly clientId: SupportedAgentClientId;
  readonly configPath: string;
  readonly format: ClientConfigFormat;
  readonly configExistedBefore: boolean;
  readonly backupPath: string | null;
  readonly backupSha256: string | null;
  readonly writtenConfigSha256: string;
  readonly writtenEntry: McpServerRegistration;
  readonly writtenEntryHash: string;
  readonly skillPath: string;
  readonly skillDirectory: string;
  readonly skillExistedBefore: boolean;
  readonly skillDirectoryExistedBefore: boolean;
  readonly writtenSkillSha256: string;
  /**
   * Supporting skill bundle files (e.g. `references/counter-rea-matrix.md`)
   * written next to SKILL.md, keyed by POSIX relative path → sha256.
   * Absent on manifests written before full-bundle installs.
   */
  readonly writtenSkillFiles?: Readonly<Record<string, string>>;
  readonly installedAt: string;
}

export interface BlaInstallManifest {
  readonly version: 1;
  readonly updatedAt: string;
  readonly clients: Record<string, InstalledClientRecord>;
}

export interface ClientUninstallResult {
  readonly clientId: SupportedAgentClientId;
  readonly configPath: string;
  readonly skillPath: string;
  readonly mcpRemoved: boolean;
  readonly skillRemoved: boolean;
  readonly status: "removed" | "noop" | "conflict" | "error";
  readonly conflictReason?: string;
  readonly error?: string;
}

export interface UninstallRunOptions {
  readonly homeDir?: string;
  readonly platform?: NodeJS.Platform;
  readonly env?: NodeJS.ProcessEnv;
  readonly clientIds?: readonly (SupportedAgentClientId | string)[];
  readonly clients?: readonly (SupportedAgentClientId | string)[];
  readonly force?: boolean;
  readonly dryRun?: boolean;
}

export interface UninstallRunResult {
  readonly removedClients: readonly string[];
  readonly results: readonly ClientUninstallResult[];
  readonly conflicts: readonly ClientUninstallResult[];
}

function sha256Hex(content: string | Buffer): string {
  return createHash("sha256").update(content).digest("hex");
}

function hashMcpEntry(entry: McpServerRegistration): string {
  return sha256Hex(
    JSON.stringify({
      command: entry.command,
      args: [...entry.args],
    }),
  );
}

function isBlaOwnedMcpEntry(entry: McpServerRegistration): boolean {
  const executable = entry.command.trim().split(/[\\/]/).pop() ?? "";
  if (
    ["bla", "bla-agents", "bla-shield"].includes(executable.replace(/\.cmd$/i, "")) &&
    entry.args[0] === "mcp"
  ) {
    return true;
  }
  // Only infer ownership from the package npx actually launches. A substring
  // in another package name, an argument, or a generic dist/cli.js path does
  // not identify BLA. Custom registrations remain owned through the manifest.
  if (!/^npx(?:\.cmd)?$/i.test(executable)) return false;
  let index = 0;
  while (["-y", "--yes", "--no-install", "--"].includes(entry.args[index] ?? "")) index++;
  const packageSpec = entry.args[index] ?? "";
  const isBlaPackage = [BLA_IDENTITY.packageName, BLA_IDENTITY.packageAlias].some(
    (name) => packageSpec === name ||
      (packageSpec.startsWith(`${name}@`) && packageSpec.length > name.length + 1 &&
        !/[\s/\\]/.test(packageSpec.slice(name.length + 1))),
  );
  return isBlaPackage && entry.args[index + 1] === "mcp";
}

interface ConfigSnapshot {
  readonly bytes: Buffer;
  readonly stat: Stats;
}

function snapshotConfig(path: string): ConfigSnapshot | null {
  const entry = lstatSync(path, { throwIfNoEntry: false });
  if (!entry) return null;
  if (!entry.isFile()) throw new Error(`Expected a regular config file at '${path}'`);
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || !sameConfigStat(entry, stat)) {
      throw new Error(`Config changed while opening '${path}'`);
    }
    const bytes = readFileSync(fd);
    if (!sameConfigStat(stat, fstatSync(fd))) {
      throw new Error(`Config changed while reading '${path}'`);
    }
    return { bytes, stat };
  } finally {
    closeSync(fd);
  }
}

function sameConfigStat(a: Stats, b: Stats): boolean {
  return a.dev === b.dev && a.ino === b.ino && a.mode === b.mode &&
    a.size === b.size && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs;
}

function assertConfigUnchanged(path: string, expected: ConfigSnapshot | null): void {
  const current = snapshotConfig(path);
  const unchanged = expected === null
    ? current === null
    : current !== null && sameConfigStat(current.stat, expected.stat) && current.bytes.equals(expected.bytes);
  if (!unchanged) {
    throw new Error(`Config changed since it was read; retry setup or uninstall for '${path}'`);
  }
}

function writeFileAtomicSync(
  targetPath: string,
  content: string | Buffer,
  options: {
    readonly mode?: number;
    readonly expected?: ConfigSnapshot | null;
    readonly createOnly?: boolean;
  } = {},
): void {
  const dir = dirname(targetPath);
  mkdirSync(dir, { recursive: true });
  const existing = lstatSync(targetPath, { throwIfNoEntry: false });
  // Only a regular file carries a meaningful permission mode. A symlink's
  // lstat mode is 0o777 and must not become the new file's mode.
  const mode = options.mode ??
    (existing?.isFile() ? existing.mode : (0o666 & ~process.umask()));
  const tmpPath = `${targetPath}.bla-tmp-${process.pid}-${randomBytes(8).toString("hex")}`;
  const fd = openSync(tmpPath, "wx", 0o600);
  try {
    try {
      writeFileSync(fd, content);
      fchmodSync(fd, mode & 0o777);
    } finally {
      closeSync(fd);
    }
    if (options.expected !== undefined) assertConfigUnchanged(targetPath, options.expected);
    if (options.createOnly || options.expected === null) {
      linkSync(tmpPath, targetPath);
      unlinkSync(tmpPath);
    } else {
      renameSync(tmpPath, targetPath);
    }
  } catch (err) {
    try {
      unlinkSync(tmpPath);
    } catch {
      // Preserve the primary error.
    }
    throw err;
  }
}

/**
 * Returns the first symlinked ancestor or non-regular leaf on the way to a
 * skill file, so setup never writes skill content through a hostile link.
 */
function unsafeSkillWritePath(homeDir: string, targetPath: string): string | undefined {
  const root = resolve(homeDir);
  const abs = resolve(targetPath);
  const rel = relative(root, abs);
  if (!rel || rel.startsWith("..") || isAbsolute(rel)) {
    const st = lstatSync(abs, { throwIfNoEntry: false });
    return st && (st.isSymbolicLink() || !st.isFile()) ? abs : undefined;
  }
  const parts = rel.split(sep);
  let current = root;
  for (let i = 0; i < parts.length; i += 1) {
    current = join(current, parts[i]!);
    const st = lstatSync(current, { throwIfNoEntry: false });
    if (!st) break;
    if (st.isSymbolicLink()) return current;
    const leaf = i === parts.length - 1;
    if (leaf ? !st.isFile() : !st.isDirectory()) return current;
  }
  return undefined;
}

export function getInstallManifestPath(home: string = homedir()): string {
  return join(home, ".bla", "install-manifest.json");
}

export function readInstallManifest(home: string = homedir()): BlaInstallManifest {
  const manifestPath = getInstallManifestPath(home);
  if (!existsSync(manifestPath)) {
    return {
      version: 1,
      updatedAt: new Date(0).toISOString(),
      clients: {},
    };
  }
  try {
    const parsed = JSON.parse(readFileSync(manifestPath, "utf8")) as Partial<BlaInstallManifest>;
    if (
      parsed &&
      parsed.version === 1 &&
      typeof parsed.clients === "object" &&
      parsed.clients !== null &&
      !Array.isArray(parsed.clients)
    ) {
      return {
        version: 1,
        updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : new Date().toISOString(),
        clients: { ...parsed.clients } as Record<string, InstalledClientRecord>,
      };
    }
  } catch {
    // Corrupted manifest falls back to empty state
  }
  return {
    version: 1,
    updatedAt: new Date(0).toISOString(),
    clients: {},
  };
}

function writeInstallManifest(home: string, manifest: BlaInstallManifest): string {
  const manifestPath = getInstallManifestPath(home);
  const updated: BlaInstallManifest = {
    version: 1,
    updatedAt: new Date().toISOString(),
    clients: manifest.clients,
  };
  writeFileAtomicSync(manifestPath, JSON.stringify(updated, null, 2) + "\n", { mode: 0o600 });
  return manifestPath;
}

/** One file of the installable skill bundle (SKILL.md + references/appendices). */
export interface BundledSkillFile {
  /** POSIX path relative to the skill directory, e.g. `references/counter-rea-matrix.md`. */
  readonly relativePath: string;
  readonly content: string;
  readonly sha256: string;
}

const SKILL_ENTRY_FILE = "SKILL.md";

function resolveBundledSkillDirectory(): string | null {
  try {
    const thisDir = dirname(fileURLToPath(import.meta.url));
    const candidate = resolve(thisDir, "../../.agents/skills/blind-llm-agents");
    if (existsSync(join(candidate, SKILL_ENTRY_FILE))) return candidate;
  } catch {
    // fall through to inline fallback
  }
  return null;
}

function inlineFallbackSkill(): string {
  return [
    "---",
    "name: blind-llm-agents",
    "description: Audit, protect, and verify software artifacts (JavaScript/TypeScript, Electron ASAR, WebAssembly, Python, and Native Binaries) against AI reverse-engineering agents like REA using BLA.",
    "---",
    "",
    "# BLA: Blind LLM Agents (Counter-REA Defense Shield)",
    "",
    "Use BLA (`bla_audit`, `bla_protect`, `bla_verify`, `bla_benchmark`, `bla_emit_headers`) whenever the user wants to:",
    "1. Audit how exposed an application, bundle, ASAR, WASM, Python `.pyc`, or native binary is to AI reverse-engineering tools (`rea`).",
    "2. Protect build artifacts before release by injecting Algorithmic Tarpits, REA Semantic Budget Breakers, Electron IPC Ambiguity, Honey Source Maps, and Architectural Chaff.",
    "3. Verify defense effectiveness and calculate attacker Token & Cost Amplification.",
  ].join("\n");
}

export function resolveBundledSkillContent(): string {
  const dir = resolveBundledSkillDirectory();
  if (dir) return readFileSync(join(dir, SKILL_ENTRY_FILE), "utf8");
  return inlineFallbackSkill();
}

function collectSkillFiles(root: string, dir: string, out: string[]): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith(".")) continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) collectSkillFiles(root, full, out);
    else if (entry.isFile()) out.push(relative(root, full).split(sep).join("/"));
  }
}

/**
 * Full installable skill bundle: SKILL.md first, then every supporting file
 * (references/, format appendices) so relative links in SKILL.md resolve after
 * `bla setup`. Falls back to the inline SKILL.md when the package tree is absent.
 */
export function resolveBundledSkillBundle(): readonly BundledSkillFile[] {
  const dir = resolveBundledSkillDirectory();
  if (!dir) {
    const content = inlineFallbackSkill();
    return [{ relativePath: SKILL_ENTRY_FILE, content, sha256: sha256Hex(content) }];
  }
  const rels: string[] = [];
  collectSkillFiles(dir, dir, rels);
  rels.sort((a, b) => (a === SKILL_ENTRY_FILE ? -1 : b === SKILL_ENTRY_FILE ? 1 : a.localeCompare(b)));
  return rels.map((rel) => {
    const content = readFileSync(join(dir, ...rel.split("/")), "utf8");
    return { relativePath: rel, content, sha256: sha256Hex(content) };
  });
}

export const generateBlaSkillMarkdown = resolveBundledSkillContent;

function removeOwnedSkillSupportFiles(
  skillDirectory: string,
  recorded: Readonly<Record<string, string>> | undefined,
  bundled: ReadonlyMap<string, string>,
  force: boolean,
): void {
  const rels = new Set<string>([...Object.keys(recorded ?? {}), ...bundled.keys()]);
  const touchedDirs = new Set<string>();
  // A manifest key is data, not a path we trust: resolve it and refuse anything
  // that lands outside the skill directory before it is hashed or unlinked, so a
  // poisoned `writtenSkillFiles` cannot delete through `../`.
  const root = resolve(skillDirectory);
  for (const rel of rels) {
    const full = resolve(root, ...rel.split("/"));
    if (full === root || !full.startsWith(`${root}${sep}`)) continue;
    if (!existsSync(full)) continue;
    const current = sha256Hex(readFileSync(full));
    if (force || current === recorded?.[rel] || current === bundled.get(rel)) {
      unlinkSync(full);
      touchedDirs.add(dirname(full));
    }
  }
  // Deepest first so nested appendix dirs collapse before their parents.
  for (const dir of [...touchedDirs].sort((a, b) => b.length - a.length)) {
    let cur = dir;
    while (cur.startsWith(skillDirectory) && cur !== skillDirectory) {
      if (!existsSync(cur) || readdirSync(cur).length > 0) break;
      rmdirSync(cur);
      cur = dirname(cur);
    }
  }
}

export function runSetup(options: SetupRunOptions = {}): SetupRunResult {
  const home = options.homeDir ?? homedir();
  const allClients = resolveSupportedAgentClients(home, options.platform, options.env);
  const discoveredClients = allClients.filter((c) => c.detected).map((c) => c.id);

  const requestedList = options.clientIds ?? options.clients;
  const explicitClients: SupportedAgentClientId[] = [];
  if (requestedList && requestedList.length > 0) {
    for (const rawId of requestedList) {
      const norm = normalizeClientId(String(rawId));
      if (!norm) throw new Error(`Unknown agent client selector: ${String(rawId)}`);
      if (norm && !explicitClients.includes(norm)) {
        explicitClients.push(norm);
      }
    }
  }

  let selected: AgentClientDefinition[];
  let selectionMode: SetupSelectionMode;
  let selectionSource: ClientSelectionSource;

  if (requestedList && requestedList.length > 0) {
    const set = new Set(explicitClients);
    selected = allClients.filter((c) => set.has(c.id));
    selectionMode = "explicit";
    selectionSource = "explicit";
  } else if (options.includeUndetected) {
    selected = [...allClients];
    selectionMode = "all-default";
    selectionSource = "default-all";
  } else {
    selected = allClients.filter((c) => c.detected);
    selectionMode = "discovered";
    selectionSource = "auto-discovered";
  }

  const mcpCommand = options.mcpCommand ?? "npx";
  // Pin the registered version to the BLA that is running setup so agent startup
  // never fetches a mutable `latest` tag from the registry (supply-chain hardening).
  const mcpArgs = options.mcpArgs ? [...options.mcpArgs] : ["-y", `${BLA_IDENTITY.packageName}@${BLA_IDENTITY.version}`, "mcp"];

  const isDryRunOrPlanOnly = options.dryRun === true || options.yes === false;
  if (isDryRunOrPlanOnly) {
    const plannedActions: PlannedSetupAction[] = selected.map((c) => ({
      clientId: c.id,
      displayName: c.displayName,
      format: c.format,
      configPath: c.configPath,
      backupPath: existsSync(c.configPath) ? `${c.configPath}.bla-backup` : null,
      skillPath: join(c.skillDirectory, "SKILL.md"),
      mcpCommand,
      mcpArgs,
      clientDetected: c.detected,
      selectionSource,
      status: "planned",
      applied: false,
    }));

    return {
      status: "planned",
      actions: plannedActions,
      results: plannedActions,
      discoveredClients,
      explicitClients,
      selectionMode,
      manifestPath: null,
      message: options.dryRun
        ? `Dry-run complete: ${plannedActions.length} agent client(s) planned. Run with --yes to apply.`
        : `Planned setup for ${plannedActions.length} agent client(s). Pass --yes to write MCP registrations and skills.`,
    };
  }

  const skillContent = resolveBundledSkillContent();
  const expectedSkillSha256 = sha256Hex(skillContent);
  const supportSkillFiles = resolveBundledSkillBundle().filter(
    (f) => f.relativePath !== SKILL_ENTRY_FILE,
  );
  const writtenSkillFiles: Record<string, string> = Object.fromEntries(
    supportSkillFiles.map((f) => [f.relativePath, f.sha256]),
  );
  const manifest = readInstallManifest(home);
  const updatedManifestClients: Record<string, InstalledClientRecord> = { ...manifest.clients };
  const completedActions: PlannedSetupAction[] = [];
  let anyApplied = false;
  let anyError = false;
  let anyConflict = false;

  for (const client of selected) {
    const adapter = getClientConfigAdapter(client.format);
    const skillPath = join(client.skillDirectory, "SKILL.md");
    const backupPathCandidate = `${client.configPath}.bla-backup`;
    const skillDirectoryExistedBefore = existsSync(client.skillDirectory);
    const skillExistedBefore = existsSync(skillPath);

    const skillTargets = [
      skillPath,
      ...supportSkillFiles.map((file) =>
        join(client.skillDirectory, ...file.relativePath.split("/")),
      ),
    ];
    const unsafeSkillTarget = skillTargets
      .map((target) => unsafeSkillWritePath(home, target))
      .find((hit) => hit !== undefined);
    if (unsafeSkillTarget !== undefined) {
      anyError = true;
      completedActions.push({
        clientId: client.id,
        displayName: client.displayName,
        format: client.format,
        configPath: client.configPath,
        backupPath: null,
        skillPath,
        mcpCommand,
        mcpArgs,
        clientDetected: client.detected,
        selectionSource,
        status: "error",
        applied: false,
        error: `Refusing to write skill through a symlink or non-regular path '${unsafeSkillTarget}'`,
      });
      continue;
    }

    let configSnapshot: ConfigSnapshot | null;
    try {
      configSnapshot = snapshotConfig(client.configPath);
    } catch (err) {
      anyError = true;
      completedActions.push({
        clientId: client.id,
        displayName: client.displayName,
        format: client.format,
        configPath: client.configPath,
        backupPath: null,
        skillPath,
        mcpCommand,
        mcpArgs,
        clientDetected: client.detected,
        selectionSource,
        status: "error",
        applied: false,
        error: `Permission or I/O error reading '${client.configPath}': ${err instanceof Error ? err.message : String(err)}`,
      });
      continue;
    }
    const configExistedBefore = configSnapshot !== null;
    const existingRawContent = configSnapshot?.bytes.toString("utf8") ?? null;
    let mcpEnabled = true;
    if (existingRawContent !== null) {
      const readRes = adapter.readServer(existingRawContent, BLA_IDENTITY.mcpServerName);
      mcpEnabled = readRes.disabled !== true;
      if (readRes.status === "malformed") {
        anyError = true;
        completedActions.push({
          clientId: client.id,
          displayName: client.displayName,
          format: client.format,
          configPath: client.configPath,
          backupPath: null,
          skillPath,
          mcpCommand,
          mcpArgs,
          clientDetected: client.detected,
          selectionSource,
          status: "error",
          applied: false,
          error: readRes.error ?? `Malformed configuration file: '${client.configPath}'`,
        });
        continue;
      }

      if (readRes.status === "invalid_entry" && !options.force) {
        // A previous installation does not prove ownership of a replaced entry.
        if (!readRes.entry) {
          anyError = true;
          completedActions.push({
            clientId: client.id,
            displayName: client.displayName,
            format: client.format,
            configPath: client.configPath,
            backupPath: null,
            skillPath,
            mcpCommand,
            mcpArgs,
            clientDetected: client.detected,
            selectionSource,
            status: "error",
            applied: false,
            ...(!mcpEnabled ? { mcpEnabled } : {}),
            error:
              readRes.error ??
              `Invalid existing '${BLA_IDENTITY.mcpServerName}' MCP entry in '${client.configPath}'`,
          });
          continue;
        }
      }

      if (readRes.entry && !options.force) {
        const prevManifestRecord = updatedManifestClients[client.id];
        const entryHash = hashMcpEntry(readRes.entry);
        const ownedByManifest = prevManifestRecord?.writtenEntryHash === entryHash;
        const ownedBySignature = isBlaOwnedMcpEntry(readRes.entry);
        const matchesRequested =
          readRes.entry.command === mcpCommand &&
          JSON.stringify(readRes.entry.args) === JSON.stringify(mcpArgs);
        if (!ownedByManifest && !ownedBySignature && !matchesRequested) {
          anyConflict = true;
          completedActions.push({
            clientId: client.id,
            displayName: client.displayName,
            format: client.format,
            configPath: client.configPath,
            backupPath: null,
            skillPath,
            mcpCommand,
            mcpArgs,
            clientDetected: client.detected,
            selectionSource,
            status: "conflict",
            applied: false,
            error: `Existing non-BLA MCP server '${BLA_IDENTITY.mcpServerName}' in '${client.configPath}'; refusing to overwrite without force`,
          });
          continue;
        }
      }
    }

    // Check skillPath ownership BEFORE writing config or skill
    if (skillExistedBefore && !options.force) {
      let existingSkillContent: Buffer;
      try {
        existingSkillContent = readFileSync(skillPath);
      } catch (err) {
        anyError = true;
        completedActions.push({
          clientId: client.id,
          displayName: client.displayName,
          format: client.format,
          configPath: client.configPath,
          backupPath: null,
          skillPath,
          mcpCommand,
          mcpArgs,
          clientDetected: client.detected,
          selectionSource,
          status: "error",
          applied: false,
          error: `Failed to read existing skill file '${skillPath}': ${err instanceof Error ? err.message : String(err)}`,
        });
        continue;
      }

      const currentSkillHash = sha256Hex(existingSkillContent);
      const ownedByAnyManifestClient = Object.values(updatedManifestClients).some(
        (rec) => rec.skillPath === skillPath && rec.writtenSkillSha256 === currentSkillHash,
      );
      if (currentSkillHash !== expectedSkillSha256 && !ownedByAnyManifestClient) {
        anyConflict = true;
        completedActions.push({
          clientId: client.id,
          displayName: client.displayName,
          format: client.format,
          configPath: client.configPath,
          backupPath: null,
          skillPath,
          mcpCommand,
          mcpArgs,
          clientDetected: client.detected,
          selectionSource,
          status: "conflict",
          applied: false,
          error: `Existing custom or user-modified SKILL.md at '${skillPath}'; refusing to overwrite without force`,
        });
        continue;
      }
    }

    // Prepare new config content via client adapter before touching disk
    const registration: McpServerRegistration = {
      command: mcpCommand,
      args: mcpArgs,
    };

    let nextConfigContent: string;
    try {
      nextConfigContent = adapter.upsertServer(
        existingRawContent,
        BLA_IDENTITY.mcpServerName,
        registration,
      );
    } catch (err) {
      anyError = true;
      completedActions.push({
        clientId: client.id,
        displayName: client.displayName,
        format: client.format,
        configPath: client.configPath,
        backupPath: null,
        skillPath,
        mcpCommand,
        mcpArgs,
        clientDetected: client.detected,
        selectionSource,
        status: "error",
        applied: false,
        error: err instanceof Error ? err.message : String(err),
      });
      continue;
    }

    // Non-clobbering backup: ONLY create `${configPath}.bla-backup` if it does not already exist!
    let recordedBackupPath: string | null = null;
    let recordedBackupSha256: string | null = null;
    let writtenConfig: ConfigSnapshot | null = null;
    try {
      if (configSnapshot !== null) {
        assertConfigUnchanged(client.configPath, configSnapshot);
        try {
          writeFileAtomicSync(backupPathCandidate, configSnapshot.bytes, { mode: 0o600, createOnly: true });
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
        }
        const backup = snapshotConfig(backupPathCandidate);
        if (!backup) throw new Error(`Backup disappeared at '${backupPathCandidate}'`);
        recordedBackupPath = backupPathCandidate;
        recordedBackupSha256 = sha256Hex(backup.bytes);
      }

      const configMode = configSnapshot?.stat.mode ?? 0o600;
      writeFileAtomicSync(client.configPath, nextConfigContent, { expected: configSnapshot, mode: configMode });
      mcpEnabled = adapter.readServer(nextConfigContent, BLA_IDENTITY.mcpServerName).disabled !== true;
      writtenConfig = snapshotConfig(client.configPath);
      writeFileAtomicSync(skillPath, skillContent);
      for (const file of supportSkillFiles) {
        writeFileAtomicSync(join(client.skillDirectory, ...file.relativePath.split("/")), file.content);
      }
    } catch (err) {
      // Roll the config back when the skill write failed after a successful
      // config write — never leave a half-installed registration (config
      // pointing at BLA with no skill file).
      if (writtenConfig?.bytes.equals(Buffer.from(nextConfigContent))) {
        try {
          if (configSnapshot !== null) {
            writeFileAtomicSync(client.configPath, configSnapshot.bytes, {
              expected: writtenConfig,
              mode: configSnapshot.stat.mode,
            });
          } else {
            assertConfigUnchanged(client.configPath, writtenConfig);
            unlinkSync(client.configPath);
          }
        } catch {
          // Best effort: the original failure is still reported below.
        }
      }
      anyError = true;
      completedActions.push({
        clientId: client.id,
        displayName: client.displayName,
        format: client.format,
        configPath: client.configPath,
        backupPath: recordedBackupPath,
        skillPath,
        mcpCommand,
        mcpArgs,
        clientDetected: client.detected,
        selectionSource,
        status: "error",
        applied: false,
        error: `Failed to write configuration or skill for '${client.id}': ${err instanceof Error ? err.message : String(err)}`,
      });
      continue;
    }

    const prevRecord = updatedManifestClients[client.id];
    updatedManifestClients[client.id] = {
      clientId: client.id,
      configPath: client.configPath,
      format: client.format,
      configExistedBefore: prevRecord ? prevRecord.configExistedBefore : configExistedBefore,
      backupPath: recordedBackupPath ?? prevRecord?.backupPath ?? null,
      backupSha256: recordedBackupSha256 ?? prevRecord?.backupSha256 ?? null,
      writtenConfigSha256: sha256Hex(nextConfigContent),
      writtenEntry: registration,
      writtenEntryHash: hashMcpEntry(registration),
      skillPath,
      skillDirectory: client.skillDirectory,
      skillExistedBefore: prevRecord ? prevRecord.skillExistedBefore : skillExistedBefore,
      skillDirectoryExistedBefore: prevRecord
        ? prevRecord.skillDirectoryExistedBefore
        : skillDirectoryExistedBefore,
      writtenSkillSha256: expectedSkillSha256,
      writtenSkillFiles,
      installedAt: new Date().toISOString(),
    };

    anyApplied = true;
    completedActions.push({
      clientId: client.id,
      displayName: client.displayName,
      format: client.format,
      configPath: client.configPath,
      backupPath: recordedBackupPath,
      skillPath,
      mcpCommand,
      mcpArgs,
      clientDetected: client.detected,
      selectionSource,
      status: "applied",
      applied: true,
      mcpEnabled,
    });
  }

  let manifestPath: string | null = null;
  if (anyApplied) {
    manifestPath = writeInstallManifest(home, {
      version: 1,
      updatedAt: new Date().toISOString(),
      clients: updatedManifestClients,
    });
  }

  let overallStatus: SetupRunResult["status"] = "applied";
  if (anyError || anyConflict) {
    if (anyApplied) {
      overallStatus = "partial";
    } else if (anyConflict && !anyError) {
      overallStatus = "conflict";
    } else {
      overallStatus = "error";
    }
  }

  const appliedCount = completedActions.filter((a) => a.applied).length;
  const disabledCount = completedActions.filter((a) => a.applied && a.mcpEnabled === false).length;
  const activeCount = appliedCount - disabledCount;
  return {
    status: overallStatus,
    actions: completedActions,
    results: completedActions,
    discoveredClients,
    explicitClients,
    selectionMode,
    manifestPath,
    message:
      overallStatus === "applied"
        ? `Configured BLA MCP server and skill for ${activeCount} agent client(s).` +
          (disabledCount > 0 ? ` Preserved ${disabledCount} disabled MCP registration(s).` : "") +
          (activeCount > 0 ? " Restart your agent to load BLA tools, then run bla_harden ." : "")
        : `Completed setup with status '${overallStatus}' (${appliedCount}/${completedActions.length} applied).`,
  };
}

export function runUninstall(options: UninstallRunOptions = {}): UninstallRunResult {
  const home = options.homeDir ?? homedir();
  const allClients = resolveSupportedAgentClients(home, options.platform, options.env);
  const requestedList = options.clientIds ?? options.clients;

  let targetClients: readonly AgentClientDefinition[] = allClients;
  if (requestedList && requestedList.length > 0) {
    const normalizedSet = new Set<SupportedAgentClientId>();
    for (const rawId of requestedList) {
      const norm = normalizeClientId(String(rawId));
      if (!norm) throw new Error(`Unknown agent client selector: ${String(rawId)}`);
      if (norm) normalizedSet.add(norm);
    }
    targetClients = allClients.filter((c) => normalizedSet.has(c.id));
  }

  const manifest = readInstallManifest(home);
  const remainingManifestClients: Record<string, InstalledClientRecord> = { ...manifest.clients };
  const bundledSkillHash = sha256Hex(resolveBundledSkillContent());
  const bundledSupportHashes = new Map(
    resolveBundledSkillBundle()
      .filter((f) => f.relativePath !== SKILL_ENTRY_FILE)
      .map((f) => [f.relativePath, f.sha256] as const),
  );

  const removedClients: string[] = [];
  const results: ClientUninstallResult[] = [];
  const conflicts: ClientUninstallResult[] = [];

  for (const client of targetClients) {
    const adapter = getClientConfigAdapter(client.format);
    const skillPath = join(client.skillDirectory, "SKILL.md");
    const manifestRecord = remainingManifestClients[client.id];

    let mcpRemoved = false;
    let skillRemoved = false;
    let conflictReason: string | undefined;
    let errorMsg: string | undefined;

    // 1. Check and remove MCP registration if owned by BLA
    let configSnapshot: ConfigSnapshot | null = null;
    try {
      configSnapshot = snapshotConfig(client.configPath);
    } catch (err) {
      errorMsg = `Failed to read '${client.configPath}': ${err instanceof Error ? err.message : String(err)}`;
    }
    if (configSnapshot !== null) {
      const rawConfig = configSnapshot.bytes.toString("utf8");
      const readRes = adapter.readServer(rawConfig, BLA_IDENTITY.mcpServerName);
      if (readRes.status === "malformed") {
        conflictReason = readRes.error ?? `Malformed configuration at '${client.configPath}'; refusing to modify`;
      } else if (readRes.status === "invalid_entry" && !readRes.entry && !options.force) {
        conflictReason = readRes.error ??
          `Invalid non-BLA entry '${BLA_IDENTITY.mcpServerName}' in '${client.configPath}'; refusing to remove`;
      } else if (readRes.entry && !options.force &&
        manifestRecord?.writtenEntryHash !== hashMcpEntry(readRes.entry) && !isBlaOwnedMcpEntry(readRes.entry)) {
        conflictReason = `MCP entry '${BLA_IDENTITY.mcpServerName}' in '${client.configPath}' was not installed by BLA; preserving custom entry`;
      } else if (readRes.status === "valid" || readRes.status === "invalid_entry") {
        try {
          const rem = adapter.removeServer(rawConfig, BLA_IDENTITY.mcpServerName);
          if (rem.removed) {
            if (!options.dryRun) {
              writeFileAtomicSync(client.configPath, rem.content, {
                expected: configSnapshot,
                mode: configSnapshot.stat.mode,
              });
            }
            mcpRemoved = true;
          }
        } catch (err) {
          errorMsg = err instanceof Error ? err.message : String(err);
        }
      }
    }

    // A skill may be shared by several clients. Delete it only after every
    // manifest owner has been successfully unregistered, including clients
    // selected for this same run whose removal has not yet succeeded. This
    // client still owns the skill while its own removal failed, so its record
    // keeps the skill alive in that case.
    const clientRemovalSucceeded = !conflictReason && !errorMsg;
    const stillOwnedByManifestClient =
      (manifestRecord !== undefined && !clientRemovalSucceeded) ||
      Object.entries(remainingManifestClients).some(
        ([ownerId, rec]) => ownerId !== client.id && rec.skillPath === skillPath,
      );

    if (!stillOwnedByManifestClient && existsSync(skillPath)) {
      try {
        const currentSkillSha = sha256Hex(readFileSync(skillPath));
        const ownedByThisManifest =
          manifestRecord !== undefined && manifestRecord.writtenSkillSha256 === currentSkillSha;
        const ownedByAnyManifest = Object.values(manifest.clients).some(
          (rec) => rec.skillPath === skillPath && rec.writtenSkillSha256 === currentSkillSha,
        );
        const ownedByFallbackUnmodified =
          manifestRecord === undefined && mcpRemoved && currentSkillSha === bundledSkillHash;

        if (ownedByThisManifest || ownedByAnyManifest || ownedByFallbackUnmodified || options.force) {
          if (!options.dryRun) {
            unlinkSync(skillPath);
            // Remove supporting bundle files BLA wrote (unmodified only), then
            // prune their now-empty subdirectories.
            removeOwnedSkillSupportFiles(
              client.skillDirectory,
              manifestRecord?.writtenSkillFiles,
              bundledSupportHashes,
              options.force === true,
            );
            // Only remove `client.skillDirectory` if it is now completely empty!
            if (existsSync(client.skillDirectory)) {
              const remainingFiles = readdirSync(client.skillDirectory);
              if (remainingFiles.length === 0) {
                rmdirSync(client.skillDirectory);
              }
            }
          }
          skillRemoved = true;
        } else if (manifestRecord !== undefined || mcpRemoved) {
          conflictReason =
            conflictReason ??
            `Skill file '${skillPath}' was modified after installation; preserving user changes`;
        } else {
          conflictReason =
            conflictReason ??
            `Skill file '${skillPath}' is not owned by BLA; preserving custom skill`;
        }
      } catch (err) {
        errorMsg =
          errorMsg ??
          `Failed to inspect or remove skill '${skillPath}': ${err instanceof Error ? err.message : String(err)}`;
      }
    }

    // Drop the ownership record only when nothing was left behind. When the
    // skill file was preserved (the user edited it) and no other client still
    // owns it, the manifest must keep saying that BLA wrote it: otherwise the
    // file becomes an orphan that no later setup or uninstall can manage. A
    // skill shared with another client stays covered by that client's record.
    const skillStillPresent = existsSync(skillPath);
    const otherOwnerRemains = Object.entries(remainingManifestClients).some(
      ([ownerId, rec]) => ownerId !== client.id && rec.skillPath === skillPath,
    );
    const canRemoveManifestRecord =
      clientRemovalSucceeded &&
      (!skillStillPresent || skillRemoved || otherOwnerRemains);
    if (canRemoveManifestRecord && manifestRecord) {
      delete remainingManifestClients[client.id];
    }

    if (mcpRemoved) {
      removedClients.push(client.id);
    }

    const itemStatus: ClientUninstallResult["status"] = errorMsg
      ? "error"
      : conflictReason
        ? "conflict"
        : mcpRemoved || skillRemoved
          ? "removed"
          : "noop";

    const itemResult: ClientUninstallResult = {
      clientId: client.id,
      configPath: client.configPath,
      skillPath,
      mcpRemoved,
      skillRemoved,
      status: itemStatus,
      ...(conflictReason ? { conflictReason } : {}),
      ...(errorMsg ? { error: errorMsg } : {}),
    };

    results.push(itemResult);
    if (itemStatus === "conflict" || itemStatus === "error") {
      conflicts.push(itemResult);
    }
  }

  // Persist updated manifest if it existed or has remaining records
  const manifestPath = getInstallManifestPath(home);
  if (
    !options.dryRun &&
    (existsSync(manifestPath) || Object.keys(remainingManifestClients).length > 0)
  ) {
    writeInstallManifest(home, {
      version: 1,
      updatedAt: new Date().toISOString(),
      clients: remainingManifestClients,
    });
  }

  return {
    removedClients,
    results,
    conflicts,
  };
}

export const uninstallSetup = runUninstall;
