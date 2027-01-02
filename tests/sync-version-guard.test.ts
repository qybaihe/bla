import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";

const repoRoot = resolveRepoRoot();
const scriptSource = readFileSync(
  join(repoRoot, "scripts", "sync-version.mjs"),
  "utf8",
);

function resolveRepoRoot(): string {
  // tests/ sits next to scripts/ at the repository root.
  return dirname(dirname(fileURLToPath(import.meta.url)));
}

const tempDirs: string[] = [];

function makeSandbox(version: string): string {
  const root = mkdtempSync(join(tmpdir(), "bla-sync-version-"));
  tempDirs.push(root);
  mkdirSync(join(root, "scripts"), { recursive: true });
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "scripts", "sync-version.mjs"), scriptSource, "utf8");
  writeFileSync(
    join(root, "package.json"),
    `${JSON.stringify({ name: "fixture", version }, null, 2)}\n`,
    "utf8",
  );
  writeFileSync(
    join(root, "src", "identity.ts"),
    `export const BLA_IDENTITY = {\n  version: "0.0.0",\n};\n`,
    "utf8",
  );
  return root;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("sync-version.mjs semver guard", () => {
  it("refuses a non-semver package.json version without touching identity.ts", () => {
    const root = makeSandbox("not-a-version");
    const identityPath = join(root, "src", "identity.ts");
    const before = readFileSync(identityPath, "utf8");
    const run = spawnSync(process.execPath, [join(root, "scripts", "sync-version.mjs")], {
      encoding: "utf8",
    });
    expect(run.status).toBe(1);
    expect(`${run.stderr}${run.stdout}`).toContain("not valid semver");
    expect(readFileSync(identityPath, "utf8")).toBe(before);
  });

  it("syncs a valid semver version as before", () => {
    const root = makeSandbox("9.9.9");
    const identityPath = join(root, "src", "identity.ts");
    const run = spawnSync(process.execPath, [join(root, "scripts", "sync-version.mjs")], {
      encoding: "utf8",
    });
    expect(run.status).toBe(0);
    expect(readFileSync(identityPath, "utf8")).toContain('version: "9.9.9"');
  });

  it("keeps the website's structured data and the Actions example on the release", () => {
    const root = makeSandbox("9.9.9");
    mkdirSync(join(root, "website"), { recursive: true });
    mkdirSync(join(root, "examples"), { recursive: true });
    const site = [
      '{ "@type": "SoftwareApplication", "softwareVersion": "3.4.3",',
      '  "releaseNotes": "https://github.com/qybaihe/bla/releases/tag/bla-agents-3.4.3",',
      '  "offers": { "@type": "Offer", "price": "0" } },',
      '{ "@type": "SoftwareSourceCode", "name": "qybaihe/bla", "version": "3.4.1",',
      '  "author": { "@id": "#organization" } },',
      '{ "@type": "WebSite", "version": "1.2.3" }',
    ].join("\n");
    writeFileSync(join(root, "website", "index.html"), site, "utf8");
    writeFileSync(
      join(root, "examples", "github-actions-defend.yml"),
      'env:\n  BLA_VERSION: "3.4.3"\n',
      "utf8",
    );
    const run = spawnSync(process.execPath, [join(root, "scripts", "sync-version.mjs")], {
      encoding: "utf8",
    });
    expect(run.status).toBe(0);
    const synced = readFileSync(join(root, "website", "index.html"), "utf8");
    expect(synced).toContain('"softwareVersion": "9.9.9"');
    expect(synced).toContain("/releases/tag/bla-agents-9.9.9");
    expect(synced).toContain('"name": "qybaihe/bla", "version": "9.9.9"');
    // A version on any other node is not the package's.
    expect(synced).toContain('{ "@type": "WebSite", "version": "1.2.3" }');
    expect(synced).not.toContain("3.4.");
    expect(readFileSync(join(root, "examples", "github-actions-defend.yml"), "utf8")).toBe(
      'env:\n  BLA_VERSION: "9.9.9"\n',
    );
  });

  it("syncs both the README badge and quick-start npx version pins", () => {
    const root = makeSandbox("9.9.9");
    writeFileSync(
      join(root, "README.md"),
      [
        "[![npm version](https://img.shields.io/badge/npm-bla--agents_v3.7.0-2563eb?style=for-the-badge&logo=npm&logoColor=white)](https://www.npmjs.com/package/bla-agents)",
        "npx -y bla-agents@3.7.0 harden . --dry-run",
        "npx -y bla-agents@3.7.0 setup",
        "",
      ].join("\n"),
      "utf8",
    );
    const run = spawnSync(process.execPath, [join(root, "scripts", "sync-version.mjs")], {
      encoding: "utf8",
    });
    expect(run.status).toBe(0);
    const readme = readFileSync(join(root, "README.md"), "utf8");
    expect(readme).toContain("npm-bla--agents_v9.9.9-2563eb");
    expect(readme).toContain("npx -y bla-agents@9.9.9 harden . --dry-run");
    expect(readme).toContain("npx -y bla-agents@9.9.9 setup");
    expect(readme).not.toContain("3.7.0");
  });

  it("keeps the SECURITY.md supported-versions table on the release line", () => {
    const root = makeSandbox("9.9.9");
    const securityPath = join(root, "SECURITY.md");
    writeFileSync(
      securityPath,
      ["| Version | Supported |", "| --- | --- |", "| 3.10.x | Yes |", "| 3.9.x and earlier | No |", ""].join(
        "\n",
      ),
      "utf8",
    );
    const run = spawnSync(process.execPath, [join(root, "scripts", "sync-version.mjs")], {
      encoding: "utf8",
    });
    expect(run.status).toBe(0);
    const synced = readFileSync(securityPath, "utf8");
    expect(synced).toContain("| 9.9.x | Yes |");
    expect(synced).toContain("| 9.8.x and earlier | No |");
    expect(synced).not.toContain("3.10.x");
  });

  it("accepts prerelease and build-metadata versions", () => {
    const root = makeSandbox("4.0.0-nightly.2+sha.abc");
    const run = spawnSync(process.execPath, [join(root, "scripts", "sync-version.mjs")], {
      encoding: "utf8",
    });
    expect(run.status).toBe(0);
    expect(readFileSync(join(root, "src", "identity.ts"), "utf8")).toContain(
      'version: "4.0.0-nightly.2+sha.abc"',
    );
  });

  it("fails loudly when identity.ts version format stops matching the rewrite", () => {
    const root = makeSandbox("9.9.9");
    // Single-quoted literal: the double-quote regex cannot match, so the old
    // behaviour logged "already at 9.9.9" and exited 0 with identity stale.
    writeFileSync(
      join(root, "src", "identity.ts"),
      `export const BLA_IDENTITY = {\n  version: '0.0.0',\n};\n`,
      "utf8",
    );
    const run = spawnSync(process.execPath, [join(root, "scripts", "sync-version.mjs")], {
      encoding: "utf8",
    });
    expect(run.status).toBe(1);
    expect(`${run.stderr}${run.stdout}`).toContain("src/identity.ts");
  });

  it("fails loudly when a version surface is present but cannot be updated", () => {
    const root = makeSandbox("9.9.9");
    // Present but unparseable: not a missing optional file, so it must not be
    // reported the same way as a skip.
    writeFileSync(join(root, "package-lock.json"), "{ not json", "utf8");
    const run = spawnSync(process.execPath, [join(root, "scripts", "sync-version.mjs")], {
      encoding: "utf8",
    });
    expect(run.status).toBe(1);
    const output = `${run.stderr}${run.stdout}`;
    expect(output).toContain("package-lock.json");
    expect(output).toContain("present but were not updated");
  });

  it("still exits 0 when an optional version surface is simply absent", () => {
    const root = makeSandbox("9.9.9");
    const run = spawnSync(process.execPath, [join(root, "scripts", "sync-version.mjs")], {
      encoding: "utf8",
    });
    expect(run.status).toBe(0);
    expect(`${run.stderr}${run.stdout}`).toContain("not present, skipped");
  });

  it("never stamps the package version onto unrebuilt CrackMe SEAL artifacts", () => {
    const root = makeSandbox("9.9.9");
    const sealDir = join(root, "challenge", "v9");
    mkdirSync(sealDir, { recursive: true });
    const sealPath = join(sealDir, "SEAL.json");
    const originalSeal = `${JSON.stringify(
      {
        schema: "bla-crackme-v9-seal/v1",
        blaVersion: "3.0.0",
        builtWithCommit: "2c5ea508cf43bc2b7b234a32533fe68659c62f60",
      },
      null,
      2,
    )}\n`;
    writeFileSync(sealPath, originalSeal, "utf8");

    const run = spawnSync(process.execPath, [join(root, "scripts", "sync-version.mjs")], {
      encoding: "utf8",
    });
    expect(run.status).toBe(0);
    expect(readFileSync(sealPath, "utf8")).toBe(originalSeal);
  });

  it("accepts historical CrackMe producer versions and rejects future or malformed ones", async () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    // @ts-expect-error seal-version.mjs ships no type declarations.
    const { sealProducerVersionError } = await import("../scripts/crackme/seal-version.mjs");
    expect(sealProducerVersionError("3.0.0", "3.10.11")).toBeNull();
    expect(sealProducerVersionError("3.10.11", "3.10.11")).toBeNull();
    expect(sealProducerVersionError("3.11.0", "3.10.11")).toMatch(/newer than/);
    expect(sealProducerVersionError("4.0.0", "3.10.11")).toMatch(/newer than/);
    expect(sealProducerVersionError("not-a-version", "3.10.11")).toMatch(/not a valid semver/);
  });
});
