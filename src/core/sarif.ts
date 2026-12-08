import { BLA_IDENTITY } from "../identity.js";
import { sanitizeTerminalText } from "./terminal-text.js";
import type { AuditReport } from "./types.js";
import type { ReleaseExposureReport } from "./release-exposure.js";

export interface SarifLog {
  readonly $schema: string;
  readonly version: "2.1.0";
  readonly runs: readonly [
    {
      readonly tool: {
        readonly driver: {
          readonly name: string;
          readonly fullName: string;
          readonly version: string;
          readonly informationUri: string;
          readonly rules: readonly {
            readonly id: string;
            readonly name: string;
            readonly shortDescription: { readonly text: string };
            readonly defaultConfiguration: {
              readonly level: "error" | "warning" | "note";
            };
          }[];
        };
      };
      readonly results: readonly {
        readonly ruleId: string;
        readonly level: "error" | "warning" | "note";
        readonly message: { readonly text: string };
        readonly locations: readonly [
          {
            readonly physicalLocation: {
              readonly artifactLocation: { readonly uri: string };
              readonly region?: { readonly startLine: number };
            };
          },
        ];
      }[];
    },
  ];
}

/** Convert a filesystem path to a URI reference without interpreting #, ? or %. */
export function sarifArtifactUri(path: string): string {
  const normalized = path.replaceAll("\\", "/");
  const encodePath = (value: string): string => value.split("/").map(encodeURIComponent).join("/");
  if (/^[A-Za-z]:\//.test(normalized)) {
    return `file:///${normalized.slice(0, 2)}${encodePath(normalized.slice(2))}`;
  }
  if (normalized.startsWith("//")) return `file:${encodePath(normalized)}`;
  if (normalized.startsWith("/")) return `file://${encodePath(normalized)}`;
  return encodePath(normalized);
}

const SARIF_LEVEL_RANK: Record<"note" | "warning" | "error", number> = {
  note: 0,
  warning: 1,
  error: 2,
};

/**
 * Formats an `AuditReport` (and optional `ReleaseExposureReport`) as a SARIF 2.1.0 JSON document
 * compatible with GitHub Code Scanning (`github/codeql-action/upload-sarif`).
 */
export function buildSarifReport(
  audit: AuditReport,
  releaseExposure?: ReleaseExposureReport | null,
): SarifLog {
  const rulesMap = new Map<
    string,
    {
      id: string;
      name: string;
      shortDescription: { text: string };
      defaultConfiguration: { level: "error" | "warning" | "note" };
    }
  >();

  const results: SarifLog["runs"][0]["results"][number][] = [];

  for (const item of audit.exposedItems) {
    const ruleId = `BLA-AUDIT-${item.kind.toUpperCase()}`;
    const level: "error" | "warning" | "note" =
      item.riskLevel === "critical"
        ? "error"
        : item.riskLevel === "high"
          ? "warning"
          : "note";

    const existingRule = rulesMap.get(ruleId);
    if (existingRule === undefined) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: `ExposedArtifact_${item.kind}`,
        shortDescription: {
          text: `Artifact surface (${item.kind}) exposed to automated reverse-engineering tool (${item.reaToolUsed})`,
        },
        defaultConfiguration: { level },
      });
    } else if (
      SARIF_LEVEL_RANK[level] > SARIF_LEVEL_RANK[existingRule.defaultConfiguration.level]
    ) {
      // A rule's default level must reflect the worst severity it carries, not
      // the first one seen, so a rule-level reader cannot understate a critical
      // item that arrived after a milder one for the same ruleId.
      existingRule.defaultConfiguration = { level };
    }

    const lineMatch = /:(\d+)$/.exec(item.location);
    const uriPart = lineMatch
      ? item.location.slice(0, lineMatch.index)
      : item.location;
    const startLine = lineMatch ? Number.parseInt(lineMatch[1]!, 10) : undefined;
    const normalizedUri = sarifArtifactUri(uriPart || audit.targetPath);

    results.push({
      ruleId,
      level,
      message: {
        text: `${sanitizeTerminalText(item.name)}: ${sanitizeTerminalText(item.reason)} (Est. reconstruction: ${item.estimatedTokensToReconstruct} tokens / $${item.estimatedCostUsd.toFixed(2)})`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: normalizedUri },
            ...(startLine && Number.isFinite(startLine) ? { region: { startLine } } : {}),
          },
        },
      ],
    });
  }

  if (releaseExposure) {
    for (const f of releaseExposure.findings) {
      const ruleId = `BLA-RELEASE-${f.kind.toUpperCase()}`;
      const level: "error" | "warning" | "note" =
        f.kind === "embedded-source-text" ? "error" : "warning";
      if (!rulesMap.has(ruleId)) {
        rulesMap.set(ruleId, {
          id: ruleId,
          name: `ReleaseExposure_${f.kind}`,
          shortDescription: { text: `Release source-map exposure (${f.kind}, ${f.representation})` },
          defaultConfiguration: { level },
        });
      }
      results.push({
        ruleId,
        level,
        message: {
          text: `${f.kind} (${f.representation}) in ${sanitizeTerminalText(f.file)} — Run "npx bla-agents defend" to replace with decoy source maps.`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: sarifArtifactUri(f.file) },
            },
          },
        ],
      });
    }
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: BLA_IDENTITY.packageName,
            fullName: BLA_IDENTITY.fullName,
            version: BLA_IDENTITY.version,
            informationUri: "https://bla.tools",
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };
}
