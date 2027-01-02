import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { BLA_IDENTITY } from "../src/identity.js";
import { BLA_MCP_TOOLS } from "../src/mcp/server.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const read = (rel: string): string => readFileSync(join(ROOT, rel), "utf8");
const escape = (value: string): string => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const packageJson = JSON.parse(read("package.json")) as {
  version: string;
  engines: { node: string };
};

function implementedBenchmarkTargets(): number {
  return [...read("src/engine/benchmark.ts").matchAll(/cases\.push\(buildCaseResult\(/g)].length;
}

describe("version and public-claim drift", () => {
  it("keeps every release surface on the package version", () => {
    const version = packageJson.version;
    expect(BLA_IDENTITY.version).toBe(version);

    expect(read("STATE.md")).toMatch(
      new RegExp(`\\*\\*Version:\\*\\*\\s*${escape(version)}`),
    );
    expect(read("NIGHTLY.md")).toMatch(
      new RegExp(`Latest release:\\s*\\*\\*${escape(version)}\\*\\*`),
    );
    expect(read(".agents/skills/blind-llm-agents/SKILL.md")).toMatch(
      new RegExp(`\\n\\s{2}version:\\s*"${escape(version)}"`),
    );

    const lock = JSON.parse(read("package-lock.json")) as {
      version: string;
      packages: Record<string, { version?: string } | undefined>;
    };
    expect(lock.version).toBe(version);
    expect(lock.packages[""]?.version).toBe(version);

    expect(read("CHANGELOG.md")).toContain(`## [${version}]`);

    // The release notes are the artifact the publish checklist points at, so
    // they have to exist for the version that is being published. The folder
    // had drifted to v3.1.1 while the package shipped 3.10.x, and nothing
    // noticed.
    expect(readdirSync(join(ROOT, "docs", "releases"))).toContain(`v${version}.md`);

    // CrackMe SEAL `blaVersion` identifies the engine version that actually
    // produced the committed `hardened/` bytes, not the current package
    // version. Release rebuilds require private release secrets, so
    // `sync-version.mjs` must never stamp a newer package version onto stale
    // artifacts. Update these pins only when `hardened/` is genuinely rebuilt.
    const committedChallengeProvenance: Record<
      string,
      { readonly blaVersion: string; readonly builtWithCommit: string }
    > = {
      v6: {
        blaVersion: "1.6.0",
        builtWithCommit: "171e67ec1f0d51af1dabe12f704525c1dbb9f3a6",
      },
      v7: {
        blaVersion: "1.6.1",
        builtWithCommit: "e621d8e4ce39ce0a4b0cfc6cb107714565e8b14b",
      },
      v8: {
        blaVersion: "2.0.0",
        builtWithCommit: "2dc4eea2411a272feb4fb820ad836fe4f36b725f",
      },
      v9: {
        blaVersion: "3.0.0",
        builtWithCommit: "2c5ea508cf43bc2b7b234a32533fe68659c62f60",
      },
    };
    for (const entry of readdirSync(join(ROOT, "challenge"), { withFileTypes: true })) {
      if (!entry.isDirectory() || !/^v\d+$/.test(entry.name)) continue;
      const sealRel = `challenge/${entry.name}/SEAL.json`;
      const seal = JSON.parse(read(sealRel)) as { blaVersion?: string; builtWithCommit?: string };
      const provenance = committedChallengeProvenance[entry.name];
      expect(provenance, `${sealRel}: record the producer engine version and build commit`).toBeDefined();
      expect(seal.blaVersion, sealRel).toBe(provenance!.blaVersion);
      expect(seal.builtWithCommit, sealRel).toBe(provenance!.builtWithCommit);
    }

    for (const rel of [".claude-plugin/plugin.json", ".codex-plugin/plugin.json"]) {
      expect((JSON.parse(read(rel)) as { version?: string }).version, rel).toBe(version);
    }

    // Claude Code's plugin manifest validator rejects skill entries that do not
    // start with "./" ("skills.0: Invalid string: must start with \".\/\""), so
    // `claude plugin install` aborts. Every manifest that declares skills must
    // use repo-root-relative, "./"-prefixed paths (see the marketplace.json
    // entry, which already does this).
    for (const rel of [".claude-plugin/plugin.json", ".codex-plugin/plugin.json"]) {
      const manifest = JSON.parse(read(rel)) as { skills?: string[] };
      for (const skill of manifest.skills ?? []) {
        expect(
          skill.startsWith("./"),
          `${rel} skills entry must start with "./" (got "${skill}")`,
        ).toBe(true);
      }
    }
    const marketplace = JSON.parse(read(".claude-plugin/marketplace.json")) as {
      plugins: Array<{ name: string; version?: string; skills?: string[] }>;
    };
    for (const plugin of marketplace.plugins) {
      expect(plugin.version, `.claude-plugin/marketplace.json ${plugin.name}`).toBe(version);
      for (const skill of plugin.skills ?? []) {
        expect(
          skill.startsWith("./"),
          `.claude-plugin/marketplace.json ${plugin.name} skills entry must start with "./" (got "${skill}")`,
        ).toBe(true);
      }
    }

    // The website's structured data: 3.4.1 stayed in SoftwareSourceCode for four releases.
    const site = read("website/index.html");
    const jsonLd = /<script type="application\/ld\+json">([\s\S]*?)<\/script>/.exec(site);
    expect(jsonLd, "website/index.html has no JSON-LD block").not.toBeNull();
    const graph = (JSON.parse(jsonLd![1]) as { "@graph": Array<Record<string, unknown>> })["@graph"];
    const node = (type: string): Record<string, unknown> | undefined =>
      graph.find((entry) => entry["@type"] === type);
    expect(node("SoftwareApplication")?.softwareVersion, "SoftwareApplication.softwareVersion").toBe(version);
    expect(node("SoftwareApplication")?.releaseNotes, "SoftwareApplication.releaseNotes").toBe(
      `https://github.com/qybaihe/bla/releases/tag/bla-agents-${version}`,
    );
    expect(node("SoftwareSourceCode")?.version, "SoftwareSourceCode.version").toBe(version);

    expect(read("examples/github-actions-defend.yml")).toMatch(
      new RegExp(`\\bBLA_VERSION:\\s*"${escape(version)}"`),
    );
  });

  it("documents the benchmark target count that the code actually implements", () => {
    const targets = implementedBenchmarkTargets();
    expect(targets).toBeGreaterThan(0);

    const claims: ReadonlyArray<readonly [string, RegExp]> = [
      ["README.md", /(\d+) showcase benchmark targets/],
      ["AGENTS.md", /\((\d+)-target showcase benchmark\)/],
      ["docs/cli-and-mcp.md", /Runs the (\d+)-target Counter-REA Showcase Benchmark suite/],
      ["docs/cli-and-mcp.md", /Runs the (\d+)-target showcase benchmark suite/],
      ["src/cli.ts", /Run the (\d+)-target Counter-REA Showcase Benchmark suite/],
      ["website/assets/i18n.js", /"(\d+)-Target Benchmark Suite"/],
      ["website/assets/i18n.js", /Run all (\d+) benchmark targets/],
      ["website/assets/i18n.js", /"(\d+) 项基准测试套件"/],
      ["website/assets/i18n.js", /全部 (\d+) 个测试目标/],
    ];

    for (const [rel, pattern] of claims) {
      const match = pattern.exec(read(rel));
      expect(match, `${rel} does not state the benchmark target count (${pattern})`).not.toBeNull();
      expect(match![1], `${rel} (${pattern})`).toBe(String(targets));
    }

    // Localized READMEs repeat the same English claim. A translation that does
    // not carry the sentence is skipped; one that does must match the code.
    for (const entry of readdirSync(join(ROOT, "docs/readme"), { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith(".md")) continue;
      const rel = `docs/readme/${entry.name}`;
      const match = /Run (\d+)-target Counter-REA benchmark/.exec(read(rel));
      if (!match) continue;
      expect(match[1], `${rel} benchmark claim`).toBe(String(targets));
    }

    const websiteReadme = read("website/README.md");
    const siteClaim = /(\d+)-target Counter-REA benchmark suite/.exec(websiteReadme);
    expect(siteClaim, "website/README.md does not state the benchmark target count").not.toBeNull();
    expect(siteClaim![1], "website/README.md benchmark claim").toBe(String(targets));
  });

  it("keeps the SECURITY.md supported-versions table on the current release line", () => {
    const [major, minor] = packageJson.version.split(".") as [string, string];
    const minorNumber = Number(minor);
    const line = `${major}.${minorNumber}.x`;
    const earlier =
      minorNumber > 0
        ? `${major}.${minorNumber - 1}.x and earlier`
        : `${Number(major) - 1}.x and earlier`;
    const security = read("SECURITY.md");
    expect(security, "SECURITY.md does not support the current minor line").toContain(
      `| ${line} | Yes |`,
    );
    expect(security, "SECURITY.md does not mark older lines unsupported").toContain(
      `| ${earlier} | No |`,
    );
  });

  it("keeps the website Node floor equal to the declared engines range", () => {
    expect(packageJson.engines.node).toBe("^22.23.4 || >=24.0.0");
    const index = read("website/index.html");
    expect(index).toContain("22.23.4");
    expect(index).not.toContain("22.13");
  });

  it("keeps every documented artifact-format count equal to the real format registry", () => {
    // Derive the count from the ArtifactFormat union minus the two sentinels.
    const union = /export type ArtifactFormat =([^;]+);/.exec(read("src/core/types.ts"));
    expect(union, "ArtifactFormat union not found").not.toBeNull();
    const members = union![1]!.match(/"[a-z0-9-]+"/g) ?? [];
    const count = members.length - 2; // directory + unknown sentinels
    expect(count).toBeGreaterThan(0);

    expect(read("src/core/detector.ts")).toContain(
      `across all ${count} artifact formats`,
    );
    expect(read("README.md")).toContain(`All ${count} format shields`);
    // Translated READMEs phrase the FAQ answer in their own language — assert
    // that each still states the CURRENT derived count somewhere.
    for (const entry of readdirSync(join(ROOT, "docs", "readme"))) {
      expect(read(`docs/readme/${entry}`), entry).toContain(String(count));
    }
    expect(read("website/index.html")).toContain(
      `${count} supported software`,
    );
    // website/README.md carried a stale count ("all 19 supported artifact
    // types") on a page that documents four defense pillars, not 19 formats.
    expect(read("website/README.md")).toContain(`${count} supported artifact formats`);
    expect(read("website/README.md")).not.toMatch(/all \d+ supported artifact types/);
  });

  it("keeps the documented MCP tool count and catalogue in step with the registry", () => {
    const tools = BLA_MCP_TOOLS.length;
    expect(tools).toBeGreaterThan(0);

    const readme = read("README.md");
    expect(readme).toContain(`MCP-${tools}_Defense_Tools`);
    expect(readme).toContain(`${tools}-Tool MCP Catalog`);

    const docs = read("docs/cli-and-mcp.md");
    const missing = BLA_MCP_TOOLS.map((tool) => tool.name).filter(
      (name) => !docs.includes(`\`${name}\``),
    );
    expect(missing, `undocumented MCP tools: ${missing.join(", ")}`).toEqual([]);
  });

  it("keeps quick start ahead of detailed evidence and explicit about its limits", () => {
    const readme = read("README.md");
    expect(readme.indexOf("## Quick start")).toBeLessThan(
      readme.indexOf("## Empirical results vs. real REA"),
    );
    expect(readme).toContain("BLA requires Node.js `^22.23.4` or `>=24.0.0`.");
    expect(readme).toContain("It does not provide white-box cryptographic secrecy");
    expect(readme).toContain("Use `harden` or `defend` after the build for WebAssembly");
    expect(readme).toContain("[contributing guide](CONTRIBUTING.md)");
    expect(readme).not.toContain("shield `.wasm` assets automatically at bundle time");
  });

  it("keeps the centered hero, showcase graphic, and comparison table ahead of quick start", () => {
    const readme = read("README.md");
    const quickStart = readme.indexOf("## Quick start");
    const hero = readme.slice(0, quickStart);
    expect(readme.startsWith('<div align="center">')).toBe(true);
    expect(hero).toContain('<img src="docs/assets/logo.png" alt="BLA Shield" width="88" />');
    expect(hero).toContain("Poison → Exhaust → Hallucinate.");
    expect(hero).toContain('src="docs/assets/bla-vs-rea-showcase.svg"');
    expect(hero).toContain("Illustrative internal cost model");
    expect(hero).toContain("GitHub_Trending");
    expect(hero.match(/<td width="33%" valign="top">/g)).toHaveLength(3);
    expect(readme.match(/bla-vs-rea-showcase\.svg/g)).toHaveLength(1);
  });

  it("keeps README quick-start npx pins on the package version", () => {
    for (const rel of ["README.md", "docs/readme/README_zh.md"]) {
      const pins = [...read(rel).matchAll(/bla-agents@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/g)].map(
        (match) => match[1],
      );
      if (rel === "README.md") {
        expect(pins.length, `${rel} must show a pinned npx command`).toBeGreaterThan(0);
      }
      for (const pin of pins) {
        expect(pin, `${rel} quick-start pin`).toBe(packageJson.version);
      }
    }
  });
});
