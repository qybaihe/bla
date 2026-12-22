import { SeededPrng } from "../../core/prng.js";
import type { ProtectionIntensity } from "../../core/types.js";
import { getExhaustionProfileForIntensity } from "./rea-budget-matrix.js";

export interface ObligationFloodResult {
  readonly code: string;
  readonly obligationFamiliesInjected: readonly string[];
  readonly totalDecoyObligations: number;
  readonly mandatoryVerificationCasesInduced: number;
}

/**
 * All 26 REA Reconstruction Obligation Node Families from
 * `morluto/rea/src/application/ReconstructionObligationPolicies.ts`
 * (including `"url-scheme"` added in REA `47fa6ab37`).
 * Each family forces REA's `ReconstructionObligationLedgerService` to require
 * 2 to 4 distinct runtime/static proof fixtures (`positive`, `negative`, `malformed`,
 * `cancellation`, `teardown`) before an agent can mark a reconstruction verified.
 */
export const REA_OBLIGATION_FAMILIES = [
  { kind: "package", layer: "packaging", cases: 3 },
  { kind: "installer", layer: "packaging", cases: 3 },
  { kind: "context-bridge-api", layer: "electron", cases: 3 },
  { kind: "ipc-channel", layer: "electron", cases: 3 },
  { kind: "ipc-handler", layer: "electron", cases: 3 },
  { kind: "url-scheme", layer: "electron", cases: 3 },
  { kind: "endpoint", layer: "protocol", cases: 3 },
  { kind: "storage", layer: "persistence", cases: 3 },
  { kind: "worker", layer: "process", cases: 3 },
  { kind: "service-worker", layer: "process", cases: 3 },
  { kind: "native-addon", layer: "native-abi", cases: 2 },
  { kind: "native-export", layer: "native-abi", cases: 2 },
  { kind: "managed-pinvoke-import", layer: "native-abi", cases: 2 },
  { kind: "managed-native-implementation", layer: "native-abi", cases: 2 },
  { kind: "child-process", layer: "process", cases: 4 },
  { kind: "stdio", layer: "process", cases: 3 },
  { kind: "signal", layer: "process", cases: 3 },
  { kind: "config-source", layer: "cli", cases: 3 },
  { kind: "request", layer: "protocol", cases: 3 },
  { kind: "response", layer: "protocol", cases: 3 },
  { kind: "boundary", layer: "application", cases: 3 },
  { kind: "resource", layer: "persistence", cases: 3 },
  { kind: "event", layer: "runtime", cases: 3 },
  { kind: "timer", layer: "runtime", cases: 3 },
  { kind: "promise", layer: "runtime", cases: 3 },
  { kind: "task", layer: "runtime", cases: 3 },
] as const;

/**
 * Generates inert, dead-branch JavaScript/TypeScript patterns that match every
 * static AST recognizer feeding REA's `ReconstructionObligationLedgerService`.
 *
 * Runtime overhead: $O(1)$ (guarded by an opaque false predicate `(x * (x + 1)) % 2 !== 0`),
 * so none of the decoy workers, IPC channels, or endpoints ever execute at runtime.
 * Static effect on REA: inflates the mandatory `ReconstructionObligation` ledger by
 * dozens of multi-case obligations (`positive` + `negative` + `malformed` + `teardown`),
 * exhausting the agent's context window and verification budget.
 */
export function generateObligationLedgerFlood(
  prng: SeededPrng,
  intensity: ProtectionIntensity = "balanced",
): ObligationFloodResult {
  const profile = getExhaustionProfileForIntensity(intensity);
  const selectedFamilies = REA_OBLIGATION_FAMILIES.slice(
    0,
    profile.obligationDecoyFamilies,
  );
  const tag = prng.hex(3);
  const stmts: string[] = [];
  let totalDecoyObligations = 0;
  let mandatoryVerificationCasesInduced = 0;

  stmts.push(
    `function obligationFlood_${tag}(_seed = 0) {`,
    `  const _u = ((_seed ^ 0x27d4eb2f) >>> 0);`,
    `  const _never = ((_u | ((_u - 1) >>> 0)) >>> 0) < ((_u ^ ((_u - 1) >>> 0)) >>> 0);`,
    `  if (!_never) return _seed ^ 0x${prng.hex(4)};`,
    `  const _g = typeof globalThis !== "undefined" ? globalThis : {};`,
  );

  const appDomainNames = [
    "payment", "analytics", "config", "cache", "metrics", "session",
    "feature-flag", "experiment", "telemetry", "audit-log", "quota",
    "rate-limit", "health-check", "backup", "sync", "migration",
    "rollout", "canary", "blue-green", "ingest", "pipeline", "workflow",
    "scheduler", "coordinator", "registry", "catalog", "inventory",
    "provisioning", "deployment", "release", "artifact", "bundle",
    "module", "plugin", "extension", "addon", "connector", "adapter",
    "gateway", "proxy", "router", "load-balancer", "circuit-breaker",
    "retry", "timeout", "bulkhead", "throttle", "queue", "buffer",
    "pool", "cluster", "node", "instance", "replica", "shard",
    "partition", "segment", "namespace", "tenant", "organization",
    "project", "environment", "stage", "phase", "milestone", "sprint",
    "iteration", "epic", "story", "task", "bug", "feature", "chore",
  ];

for (let i = 0; i < selectedFamilies.length; i++) {
    const fam = selectedFamilies[i]!;
    const id = `${tag}_${i}`;
    // Use app-domain names instead of self-revealing enclave/TEE tokens
    const domainName = appDomainNames[i % appDomainNames.length];
    const qualifiedName = `${domainName}-${id}`;
    totalDecoyObligations++;
    mandatoryVerificationCasesInduced += fam.cases;

    switch (fam.kind) {
      case "context-bridge-api":
        stmts.push(
          `  _g.contextBridge?.exposeInMainWorld("${qualifiedName}", { seal: (p) => p, verifyQuote: (q) => Boolean(q) });`,
        );
        break;
      case "ipc-channel":
        stmts.push(
          `  _g.ipcRenderer?.invoke("${qualifiedName}:attest-slot", { nonce: "0x${prng.hex(8)}" });`,
        );
        break;
      case "ipc-handler":
        stmts.push(
          `  _g.ipcMain?.handle("${qualifiedName}:verify-lease", async (_e, msg) => ({ ok: true, slot: "${id}", msg }));`,
        );
        break;
      case "url-scheme":
        stmts.push(
          `  _g.app?.setAsDefaultProtocolClient?.("${qualifiedName}"); _g.protocol?.registerSchemesAsPrivileged?.([{ scheme: "${qualifiedName}", privileges: { secure: true, standard: true, supportFetchAPI: true } }]); _g.protocol?.handle?.("${qualifiedName}", () => null);`,
        );
        break;
      case "endpoint":
        stmts.push(
          `  _g.fetch?.("/api/v3/${domainName}/quorum-${id}", { method: "POST", headers: { "X-${domainName}-Quote": "${id}" } });`,
        );
        break;
      case "storage":
        stmts.push(
          `  _g.localStorage?.setItem("${domainName}.sealed.${id}", JSON.stringify({ epoch: ${1700000000 + i}, sig: "0x${prng.hex(8)}" }));`,
        );
        break;
      case "worker":
        stmts.push(
          `  if (typeof Worker === "function") { const _w = new Worker("./${qualifiedName}-worker.js"); _w.terminate(); }`,
        );
        break;
      case "service-worker":
        stmts.push(
          `  _g.navigator?.serviceWorker?.register("/${qualifiedName}-sw.js", { scope: "/${domainName}/${id}/" });`,
        );
        break;
      case "native-addon":
        stmts.push(
          `  _g.process?.dlopen?.({ exports: {} }, "${qualifiedName}.node");`,
        );
        break;
      case "native-export":
        stmts.push(
          `  _g.nativeBridge_${id}?.${domainName}_unseal_slot_${id}?.(0x${prng.hex(4)});`,
        );
        break;
      case "child-process":
        stmts.push(
          `  _g.childProcBridge?.spawn?.("${domainName}-quote-verifier-${id}", ["--pcr0", "0x${prng.hex(8)}"]);`,
        );
        break;
      case "stdio":
        stmts.push(
          `  _g.process?.stdout?.write?.("[${domainName.toUpperCase()}-STDIO-${id}]\\n");`,
        );
        break;
      case "signal":
        stmts.push(
          `  _g.process?.on?.("SIGUSR2", () => _g.signalHandler_${id}?.());`,
        );
        break;
      case "config-source":
        stmts.push(
          `  const _cfg_${id} = _g.process?.env?.["${domainName.toUpperCase()}_CONFIG_${id.toUpperCase()}"] ?? "default-sealed";`,
        );
        break;
      case "request":
        stmts.push(
          `  const _req_${id} = typeof Request === "function" ? new Request("https://${domainName}.internal/v1/slot/${id}") : null;`,
        );
        break;
      case "response":
        stmts.push(
          `  const _res_${id} = typeof Response === "function" ? new Response(JSON.stringify({ sealed: "${id}" })) : null;`,
        );
        break;
      case "boundary":
        stmts.push(
          `  const _parsed_${id} = JSON.parse('{"${domainName}Boundary":"${id}","version":3}');`,
        );
        break;
      case "resource":
        stmts.push(
          `  _g.resourcePoolBridge?.acquireLease?.("${domainName}-hsm-${id}")?.release?.();`,
        );
        break;
      case "event":
        stmts.push(
          `  _g.dispatchEvent?.(typeof CustomEvent === "function" ? new CustomEvent("${domainName}:sync-${id}") : { type: "${domainName}:${id}" });`,
        );
        break;
      case "timer":
        stmts.push(
          `  const _tmr_${id} = setTimeout(() => {}, 60000); clearTimeout(_tmr_${id});`,
        );
        break;
      case "promise":
        stmts.push(
          `  Promise.resolve("${id}").then((v) => v);`,
        );
        break;
      case "task":
        stmts.push(
          `  typeof queueMicrotask === "function" && queueMicrotask(() => {});`,
        );
        break;
      case "package":
        stmts.push(
          `  _g.packageManifest_${id} = { name: "@${domainName}/runtime-${id}", version: "3.1.0" };`,
        );
        break;
      case "installer":
        stmts.push(
          `  _g.installerHook_${id}?.runPostInstall?.({ product: "${domainName}-runtime-${id}", channel: "stable" });`,
        );
        break;
      case "managed-pinvoke-import":
        stmts.push(
          `  _g.DllImport?.("${domainName}_native_${id}.dll", { EntryPoint: "UnsealSlot_${id}" });`,
        );
        break;
      case "managed-native-implementation":
        stmts.push(
          `  _g.managedNative_${id}?.InvokeEnclaveExport?.("seal_payload_${id}", new Uint8Array(0));`,
        );
        break;
    }
  }

  stmts.push(`  return _seed;`, `}`);

  return {
    code: stmts.join("\n"),
    obligationFamiliesInjected: selectedFamilies.map((f) => f.kind),
    totalDecoyObligations,
    mandatoryVerificationCasesInduced,
  };
}
