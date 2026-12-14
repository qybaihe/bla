import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { BLA_MCP_TOOLS } from "../src/mcp/server.js";

/**
 * Maintainable expectation list: engine capabilities agents rely on that MCP
 * must expose. Add a row when a new engine knob is intentionally hung on MCP;
 * do not assert raw schema prose — only tool name + param keys.
 *
 * This is NOT "full CLI mirror"; only the agreed agent-facing surface.
 */
const EXPECTED_MCP_ENGINE_CAPABILITIES: ReadonlyArray<{
  readonly tool: string;
  readonly params: readonly string[];
}> = Object.freeze([
  {
    tool: "bla_harden",
    params: [
      "directory",
      "intensity",
      "emit_manifest",
      "llm_directives",
      "weave_decoys",
      "self_seal",
      "sqlite_eval_trap",
      "require_agent_weave",
      "wasm_preserve_exports",
      "allow_lane_independent",
      "allow_plaintext_seal",
      "allow_wasm_clear_params",
      "allow_stable_panel_derive",
      "allow_js_aes_unwrap",
      "allow_panel_offline_oracle",
      "allow_js_wasm_hydrate_dump",
      "allow_wasm_xor_mask_sidecar",
      "allow_wasm_seal_xor_known_plaintext",
      "allow_release_hygiene_leak",
      "seed",
      "dry_run",
      "max_artifacts",
      "confirm_overwrite",
      "output_directory",
      "apply",
      "restore",
      "exclude",
    ],
  },
  {
    tool: "bla_discover",
    params: ["directory", "max_artifacts", "exclude"],
  },
  {
    tool: "bla_defend",
    params: [
      "input_path",
      "output_path",
      "intensity",
      "emit_manifest",
      "llm_directives",
      "weave_decoys",
      "self_seal",
      "sqlite_eval_trap",
      "require_agent_weave",
      "wasm_preserve_exports",
      "allow_lane_independent",
      "allow_plaintext_seal",
      "allow_wasm_clear_params",
      "allow_stable_panel_derive",
      "allow_js_aes_unwrap",
      "allow_panel_offline_oracle",
      "allow_js_wasm_hydrate_dump",
      "allow_wasm_xor_mask_sidecar",
      "allow_wasm_seal_xor_known_plaintext",
      "allow_release_hygiene_leak",
      "seed",
      "in_place",
      "confirm_overwrite",
    ],
  },
  {
    tool: "bla_protect",
    params: [
      "input_path",
      "output_path",
      "intensity",
      "weave_decoys",
      "self_seal",
      "sqlite_eval_trap",
      "wasm_preserve_exports",
      "allow_lane_independent",
      "allow_plaintext_seal",
      "allow_wasm_clear_params",
      "allow_stable_panel_derive",
      "allow_js_aes_unwrap",
      "allow_panel_offline_oracle",
      "allow_js_wasm_hydrate_dump",
      "allow_wasm_xor_mask_sidecar",
      "allow_wasm_seal_xor_known_plaintext",
      "allow_release_hygiene_leak",
      "seed",
      "llm_directives",
      "in_place",
      "honey_source_maps",
      "confirm_overwrite",
    ],
  },
  {
    tool: "bla_verify",
    params: [
      "target_path",
      "original_path",
      "self_seal_enabled",
      "wasm_export_rename_applied",
      "numeric_template_leak_known",
      "summary_path",
      "run_id",
      "manifest_path",
      "public_key_path",
      "require_pinned_key",
    ],
  },
  {
    tool: "bla_lint",
    params: [
      "directory",
      "intensity",
      "allow_plaintext_seal",
      "allow_wasm_clear_params",
      "allow_js_aes_unwrap",
      "allow_js_wasm_hydrate_dump",
      "allow_wasm_xor_mask_sidecar",
      "allow_wasm_seal_xor_known_plaintext",
      "allow_lane_independent",
      "allow_stable_panel_derive",
      "allow_panel_offline_oracle",
      "allow_release_hygiene_leak",
    ],
  },
  {
    tool: "bla_lint_lanes",
    params: ["path", "allow_lane_independent"],
  },
  {
    tool: "bla_lint_seal",
    params: ["path"],
  },
  {
    tool: "bla_lint_wasm_params",
    params: ["path"],
  },
  {
    tool: "bla_lint_panel_derive",
    params: ["path", "allow_stable_panel_derive", "allow_panel_offline_oracle"],
  },
  {
    tool: "bla_lint_js_aes_unwrap",
    params: ["path"],
  },
  {
    tool: "bla_lint_js_wasm_hydrate_dump",
    params: ["path"],
  },
  {
    tool: "bla_lint_wasm_xor_mask_sidecar",
    params: ["path"],
  },
  {
    tool: "bla_lint_wasm_seal_xor_known_plaintext",
    params: ["path", "seal_path"],
  },
  {
    tool: "bla_run_lookup",
    params: ["summary_path", "run_id"],
  },
  {
    tool: "bla_rea_drift",
    params: ["rea_root"],
  },
  {
    tool: "bla_lint_integrity_coverage",
    params: ["path"],
  },
  {
    tool: "bla_polymorph_report",
    params: ["dir_a", "dir_b", "expect", "same_threshold", "different_threshold"],
  },
  {
    tool: "bla_encrypt_strings",
    params: ["path", "seed", "out_dir", "include_urls", "dry_run", "confirm_overwrite"],
  },
  {
    tool: "bla_lint_plaintext_secrets",
    params: ["path", "allow_plaintext_string"],
  },
  {
    tool: "bla_bind_scope",
    params: ["directory", "domains", "valid_from", "valid_until", "entry_path", "out_dir", "dry_run", "confirm_overwrite"],
  },
  {
    tool: "bla_lint_bind_scope",
    params: ["path", "allow_missing_bind_runtime"],
  },
  {
    tool: "bla_init",
    params: ["directory", "overwrite", "confirm_overwrite"],
  },
  {
    tool: "bla_weave_plan",
    params: ["path", "max_targets"],
  },
  {
    tool: "bla_verify_weave",
    params: ["path", "max_targets", "scope", "verbose"],
  },
  {
    tool: "bla_redteam_report",
    params: ["execute", "rea_root", "report_path"],
  },
]);

describe("MCP ↔ engine capability parity (agent-facing)", () => {
  it("exposes every agreed engine capability on the named MCP tools", () => {
    for (const expected of EXPECTED_MCP_ENGINE_CAPABILITIES) {
      const tool = BLA_MCP_TOOLS.find((t) => t.name === expected.tool);
      expect(tool, `missing MCP tool ${expected.tool}`).toBeDefined();
      const props = Object.keys(tool!.inputSchema.properties);
      for (const param of expected.params) {
        expect(props, `${expected.tool} missing param ${param}`).toContain(param);
      }
    }
  });

  it("keeps headline tool/format counts equal to the registries", () => {
    // Derived, never hard-coded: the next tool/format addition must either
    // update every surface below or fail here instead of silently
    // invalidating badges, manifests, and llms.txt.
    const root = fileURLToPath(new URL("..", import.meta.url));
    const read = (rel: string): string => readFileSync(join(root, rel), "utf8");
    const toolCount = BLA_MCP_TOOLS.length;
    const formatUnion = /export type ArtifactFormat =([^;]+);/.exec(read("src/core/types.ts"));
    expect(formatUnion, "ArtifactFormat union not found").not.toBeNull();
    const formatCount = (formatUnion![1]!.match(/"[a-z0-9-]+"/g) ?? []).length - 2; // directory + unknown

    // Phrasing differs per surface; pin each surface's own headline form.
    const surfaces: ReadonlyArray<readonly [string, string, string]> = [
      ["README.md", `${toolCount}-Tool`, `${formatCount} format shields`],
      ["website/llms.txt", `${toolCount} tools`, `${formatCount} software`],
      ["website/site.webmanifest", `${toolCount} tools`, `${formatCount} software`],
    ];
    for (const [rel, toolNeedle, formatNeedle] of surfaces) {
      const text = read(rel);
      expect(text, `${rel} tool count`).toContain(toolNeedle);
      expect(text, `${rel} format count`).toContain(formatNeedle);
    }
  });

  it("does not register duplicate tool names", () => {
    const names = BLA_MCP_TOOLS.map((t) => t.name);
    expect(new Set(names).size).toBe(names.length);
  });

  it("declares destructiveHint on mutating tools so clients can prompt", () => {
    const mutating = [
      "bla_harden",
      "bla_defend",
      "bla_protect",
      "bla_init",
      "bla_encrypt_strings",
      "bla_bind_scope",
      "bla_redteam_report",
    ];
    for (const name of mutating) {
      const tool = BLA_MCP_TOOLS.find((t) => t.name === name);
      expect(tool, `missing MCP tool ${name}`).toBeDefined();
      expect(tool!.annotations?.readOnlyHint, name).toBe(false);
      expect(tool!.annotations?.destructiveHint, name).toBe(true);
    }
    // Read-only tools must stay non-destructive.
    for (const name of ["bla_audit", "bla_verify", "bla_doctor"]) {
      const tool = BLA_MCP_TOOLS.find((t) => t.name === name);
      expect(tool, `missing MCP tool ${name}`).toBeDefined();
      expect(tool!.annotations?.readOnlyHint, name).toBe(true);
      expect(tool!.annotations?.destructiveHint, name).toBe(false);
    }
  });
});
