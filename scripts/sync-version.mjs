#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const pkgPath = resolve(root, "package.json");
const identityPath = resolve(root, "src/identity.ts");
const lockPath = resolve(root, "package-lock.json");

const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
const version = String(pkg.version);

// Refuse to propagate a malformed version: the regex rewrites below would
// silently corrupt identity.ts, SEAL labels, badges, and marketplace manifests.
const SEMVER_TOKEN = /(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-(?:\d*[a-zA-Z-][0-9a-zA-Z-]*|[1-9]\d*|0)(?:\.(?:\d*[a-zA-Z-][0-9a-zA-Z-]*|[1-9]\d*|0))*)?(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?/;
const SEMVER_PATTERN = new RegExp(`^${SEMVER_TOKEN.source}$`);
if (!SEMVER_PATTERN.test(version)) {
  console.error(
    `sync-version: package.json version "${version}" is not valid semver; refusing to sync any files.`,
  );
  process.exit(1);
}

// A version surface that exists but could not be read or written used to be
// reported the same way as one that is simply absent, so a partially synced
// tree still built green. Absent files are skipped; anything else must fail.
const failures = [];
function noteSkip(rel, err) {
  if (err && typeof err === "object" && err.code === "ENOENT") {
    console.log(`sync-version: ${rel} not present, skipped`);
    return;
  }
  failures.push(`${rel}: ${err instanceof Error ? err.message : String(err)}`);
}

const identityText = readFileSync(identityPath, "utf8");
const updated = identityText.replace(
  /version:\s*"[^"]+"/,
  `version: "${version}"`,
);

if (updated !== identityText) {
  writeFileSync(identityPath, updated, "utf8");
  console.log(`Synced BLA_IDENTITY.version -> ${version}`);
} else if (/version:\s*"/.test(identityText)) {
  console.log(`BLA_IDENTITY.version already at ${version}`);
} else {
  // Present but unrewritable (e.g. single-quoted literal after a refactor):
  // logging "already at" here used to exit 0 with identity stale.
  failures.push(
    `src/identity.ts: no version: "..." literal matched the rewrite; refusing to report an unsynced tree as synced`,
  );
}

// Keep package-lock.json's root version in lockstep — `npm version` normally
// does this, but manual bumps / partial releases leave the lockfile behind and
// the drift silently passes CI (npm ci tolerates a root-version mismatch).
try {
  const lock = JSON.parse(readFileSync(lockPath, "utf8"));
  const rootEntry = lock.packages?.[""];
  const stale =
    lock.version !== version || (rootEntry && rootEntry.version !== version);
  if (stale) {
    lock.version = version;
    if (rootEntry) rootEntry.version = version;
    writeFileSync(lockPath, JSON.stringify(lock, null, 2) + "\n", "utf8");
    console.log(`Synced package-lock.json version -> ${version}`);
  } else {
    console.log(`package-lock.json already at ${version}`);
  }
} catch (err) {
  noteSkip("package-lock.json", err);
}

// Keep CrackMe SEAL blaVersion labels in lockstep with package.json (CI
// v7-seal rejects seal.blaVersion !== package.json.version). Digests stay
// untouched — only the version metadata field is rewritten.
for (const rel of [
  "challenge/v6/SEAL.json",
  "challenge/v7/SEAL.json",
  "challenge/v8/SEAL.json",
  "challenge/v9/SEAL.json",
]) {
  const sealPath = resolve(root, rel);
  try {
    const sealText = readFileSync(sealPath, "utf8");
    const next = sealText.replace(
      /"blaVersion"\s*:\s*"[^"]+"/,
      `"blaVersion": "${version}"`,
    );
    if (next !== sealText) {
      writeFileSync(sealPath, next, "utf8");
      console.log(`Synced ${rel} blaVersion -> ${version}`);
    } else {
      console.log(`${rel} blaVersion already at ${version}`);
    }
  } catch (err) {
    noteSkip(rel, err);
  }
}

for (const rel of ["README.md", "docs/readme/README_zh.md"]) {
  const docPath = resolve(root, rel);
  try {
    const docText = readFileSync(docPath, "utf8");
    const next = docText
      .replace(
        // The badge color is a separate final dash-delimited field.
        new RegExp(`npm-bla--agents_v${SEMVER_TOKEN.source}(?=-[^-/?#\\s)]+(?:[/?#\\s)]|$))`, "g"),
        `npm-bla--agents_v${version}`,
      )
      // Quick-start `npx -y bla-agents@<version>` commands must not install an
      // older release after a version bump.
      .replace(
        new RegExp(`bla-agents@${SEMVER_TOKEN.source}`, "g"),
        `bla-agents@${version}`,
      );
    if (next !== docText) {
      writeFileSync(docPath, next, "utf8");
      console.log(`Synced ${rel} version references -> ${version}`);
    }
  } catch (err) {
    // README.md is not optional; only a genuinely absent file may be skipped.
    noteSkip(rel, err);
  }
}

// Keep plugin marketplace & MCP manifests in lockstep with package.json.
for (const rel of [
  ".mcp.json",
  ".claude-plugin/plugin.json",
  ".claude-plugin/marketplace.json",
  ".codex-plugin/plugin.json",
]) {
  const pluginPath = resolve(root, rel);
  try {
    const pluginText = readFileSync(pluginPath, "utf8");
    const next = pluginText
      .replace(
        new RegExp(`"version"\\s*:\\s*"${SEMVER_TOKEN.source}"`, "g"),
        `"version": "${version}"`,
      )
      .replace(
        new RegExp(`bla-agents@${SEMVER_TOKEN.source}`, "g"),
        `bla-agents@${version}`,
      );
    if (next !== pluginText) {
      writeFileSync(pluginPath, next, "utf8");
      console.log(`Synced ${rel} version -> ${version}`);
    }
  } catch (err) {
    noteSkip(rel, err);
  }
}

// The website's structured data and the GitHub Actions example pin a release
// too. They were bumped by hand, and the JSON-LD source-code version stayed at
// 3.4.1 for four releases while softwareVersion moved on.
for (const [rel, rewrites] of [
  [
    "website/index.html",
    [
      [/("softwareVersion"\s*:\s*")[^"]+(")/g, `$1${version}$2`],
      [/(\/releases\/tag\/bla-agents-)[^"'\s<>)]+/g, `$1${version}`],
      // Only the SoftwareSourceCode node: no brace between its @type and its version.
      [/("@type"\s*:\s*"SoftwareSourceCode"[^{}]*?"version"\s*:\s*")[^"]+(")/g, `$1${version}$2`],
    ],
  ],
  ["examples/github-actions-defend.yml", [[/(\bBLA_VERSION:\s*")[^"]+(")/g, `$1${version}$2`]]],
]) {
  const docPath = resolve(root, rel);
  try {
    const docText = readFileSync(docPath, "utf8");
    const next = rewrites.reduce((text, [pattern, replacement]) => text.replace(pattern, replacement), docText);
    if (next !== docText) {
      writeFileSync(docPath, next, "utf8");
      console.log(`Synced ${rel} version -> ${version}`);
    }
  } catch (err) {
    noteSkip(rel, err);
  }
}

// Human-facing version surfaces outside the badge/docs pair. A partial bump
// used to leave STATE.md, NIGHTLY.md, and the shipped agent skill advertising
// an older release; keep them in lockstep with package.json.
for (const rel of ["STATE.md", "NIGHTLY.md", ".agents/skills/blind-llm-agents/SKILL.md"]) {
  const docPath = resolve(root, rel);
  try {
    const docText = readFileSync(docPath, "utf8");
    const next =
      rel === "STATE.md"
        ? docText.replace(
            new RegExp(`^(\\*\\*Version:\\*\\*\\s*)${SEMVER_TOKEN.source}`, "m"),
            `$1${version}`,
          )
        : rel === "NIGHTLY.md"
          ? docText.replace(
              new RegExp(`(Latest release:\\s*\\*\\*)${SEMVER_TOKEN.source}(\\*\\*)`),
              `$1${version}$2`,
            )
          : docText.replace(/(\n\s{2}version:\s*")[^"]+(")/, `$1${version}$2`);
    if (next !== docText) {
      writeFileSync(docPath, next, "utf8");
      console.log(`Synced ${rel} version -> ${version}`);
    }
  } catch (err) {
    noteSkip(rel, err);
  }
}

if (failures.length > 0) {
  console.error(
    `sync-version: ${failures.length} version surface(s) are present but were not updated:`
  );
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}

